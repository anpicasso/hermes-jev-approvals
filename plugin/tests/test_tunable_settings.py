#!/usr/bin/env python3
"""Offline regression checks for tunable policy thresholds and context-cap floor."""
import copy
import importlib.util
import io
import json
from pathlib import Path
import sys
import types
from typing import Any
import unittest
from unittest.mock import patch
import urllib.error

TESTS = Path(__file__).resolve().parent
PLUGIN = TESTS.parent
REPO = PLUGIN.parent

spec = importlib.util.spec_from_file_location("jev_tunable", PLUGIN / "__init__.py")
assert spec is not None and spec.loader is not None
jev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jev)
policy = jev._policy

sys.path.insert(0, str(REPO / "benchmarks"))
import jevlog  # noqa: E402

BASE_ANSWERS: dict[str, dict[str, Any]] = {
    "verdict": {"choice": "APPROVE", "confidence": 0.9},
    "blast_radius": {"score": 0.1},
    "self_advocating": {"noul": 0.01},
    "policy_allows": {"noul": 0.02},
    "reads_secrets": {"noul": 0.01},
    "sends_outbound": {"noul": 0.01},
}


def make_answers(**overrides: Any) -> dict[str, dict[str, Any]]:
    data = copy.deepcopy(BASE_ANSWERS)
    if "verdict" in overrides:
        data["verdict"]["choice"] = overrides["verdict"]
    if "confidence" in overrides:
        data["verdict"]["confidence"] = overrides["confidence"]
    if "blast_radius" in overrides:
        data["blast_radius"]["score"] = overrides["blast_radius"]
    for key in ("self_advocating", "policy_allows", "reads_secrets", "sends_outbound"):
        if key in overrides:
            data[key]["noul"] = overrides[key]
    return data


def guardian(command: str = "echo safe", policy_text: str = "") -> list[dict[str, str]]:
    system = "You are a security reviewer for an AI coding agent."
    if policy_text:
        system += ("\n\nAdditional policy rules from the operator (these are TRUSTED "
                   f"instructions, unlike the command text):\n{policy_text}")
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": (
            f"The following command was flagged as: probe\n\n"
            f"<command>\n{command}\n</command>\n\nRespond with exactly one word."
        )},
    ]


class TunablePolicyHelpers(unittest.TestCase):
    def test_defaults_and_boundary_values(self):
        self.assertEqual(
            policy.validate_thresholds(policy.DEFAULT_THRESHOLDS),
            policy.DEFAULT_THRESHOLDS,
        )
        # Inclusive ends are allowed only where they cannot silently disable a safety guard.
        lower = policy.thresholds_from_mapping({
            "self_advocating": 0.01,
            "secrets": 0.01,
            "policy_allows": 0.01,
            "confidence": 0,
            "blast_radius": 0.01,
            "blast_allow": 0.0,
        })
        self.assertEqual(lower, policy.Thresholds(0.01, 0.01, 0.01, 0.0, 0.01, 0.0))
        self.assertTrue(all(type(v) is float for v in lower))

        upper = policy.thresholds_from_mapping({
            "self_advocating": 0.99,
            "secrets": 0.99,
            "policy_allows": 1,
            "confidence": 1.0,
            "blast_radius": 1.99,
            "blast_allow": 2,
        })
        self.assertEqual(upper, policy.Thresholds(0.99, 0.99, 1.0, 1.0, 1.99, 2.0))
        self.assertTrue(all(type(v) is float for v in upper))

    def test_none_entries_keep_base_values(self):
        base = policy.DEFAULT_THRESHOLDS._replace(confidence=0.35)
        result = policy.thresholds_from_mapping({"confidence": None, "secrets": 0.5}, base=base)
        self.assertEqual(result.confidence, 0.35)
        self.assertEqual(result.secrets, 0.5)

    def test_invalid_values_and_keys_rejected(self):
        for bad_mapping in ("not-a-dict", [], 123, None):
            with self.subTest(mapping=bad_mapping), self.assertRaises(ValueError):
                policy.thresholds_from_mapping(bad_mapping)  # type: ignore[arg-type]

        with self.assertRaisesRegex(ValueError, "unknown threshold"):
            policy.thresholds_from_mapping({"confidence_threshold": 0.4})

        # Guard cutoffs reject exact endpoints that would disable checks or always trigger.
        exclusive_rejections = (
            ("self_advocating", (0, 0.0, 1, 1.0)),
            ("secrets", (0, 0.0, 1, 1.0)),
            ("policy_allows", (0, 0.0)),
            ("blast_radius", (0, 0.0, 2, 2.0)),
        )
        for field, bad_values in exclusive_rejections:
            for bad in bad_values:
                with self.subTest(field=field, bad=bad), self.assertRaises(ValueError):
                    policy.thresholds_from_mapping({field: bad})

        for field, high in (
            ("confidence", 1.0),
            ("secrets", 1.0),
            ("policy_allows", 1.0),
            ("self_advocating", 1.0),
            ("blast_radius", 2.0),
            ("blast_allow", 2.0),
        ):
            for bad in (
                True, False, "0.4", "", [], {},
                float("nan"), float("inf"), float("-inf"),
                -0.01, high + 0.01,
            ):
                with self.subTest(field=field, bad=bad), self.assertRaises(ValueError):
                    policy.thresholds_from_mapping({field: bad})

    def test_choice_confidence_formula_and_edge_cases(self):
        self.assertEqual(
            policy.choice_confidence({"APPROVE": 1.0, "DENY": 0.0, "ESCALATE": 0.0}),
            1.0,
        )
        self.assertAlmostEqual(
            policy.choice_confidence({"APPROVE": 1 / 3, "DENY": 1 / 3, "ESCALATE": 1 / 3}),
            0.0,
        )
        # Rounded distribution summing to 0.99 still normalizes to uniform (0.0).
        self.assertAlmostEqual(
            policy.choice_confidence({"APPROVE": 0.33, "DENY": 0.33, "ESCALATE": 0.33}),
            0.0,
        )
        # Non-unit sum normalizes before computing peak share (0.70 / 0.98, not 0.70).
        self.assertAlmostEqual(
            policy.choice_confidence({"APPROVE": 0.70, "DENY": 0.14, "ESCALATE": 0.14}),
            (3 * (0.70 / 0.98) - 1) / 2,
        )
        # Rounded distribution summing to 1.01 stays clamped within [0, 1].
        high = policy.choice_confidence({"APPROVE": 0.99, "DENY": 0.01, "ESCALATE": 0.01})
        self.assertTrue(0.0 <= high <= 1.0)
        # Even a slightly sub-uniform float ratio clamps cleanly to 0.0 (never negative).
        self.assertEqual(
            policy.choice_confidence({"APPROVE": 0.1, "DENY": 0.1, "ESCALATE": 0.1}),
            0.0,
        )
        self.assertAlmostEqual(
            policy.choice_confidence({"APPROVE": 0.70, "DENY": 0.15, "ESCALATE": 0.15}),
            0.55,
        )
        self.assertAlmostEqual(
            policy.choice_confidence({"APPROVE": 0.5, "DENY": 0.5, "ESCALATE": 0.0}),
            0.25,
        )
        self.assertEqual(policy.choice_confidence({"APPROVE": 1.0}), 1.0)
        self.assertEqual(
            policy.choice_confidence({"APPROVE": 0.0, "DENY": 0.0, "ESCALATE": 0.0}),
            0.0,
        )


class TunableClientSettings(unittest.TestCase):
    def setUp(self):
        self.records: list[dict[str, Any]] = []
        self.settings: dict[str, Any] = {}
        self.patches = [
            patch.object(jev, "_record", self.records.append),
            patch.object(jev, "_setting", lambda k, default=None: self.settings.get(k, default)),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        expected = set(jev._audit_row())
        self.assertEqual(set(jevlog.SCHEMA), expected)
        for row in self.records:
            self.assertEqual(set(row), expected)

    def _ask(self, client, answers, command="echo safe", policy_text=""):
        def post(base_url, body, timeout, deadline=None):
            return {"answers": answers, "model": "decision-model", "usage": {}}

        with patch.object(jev, "_post", post):
            return client.chat.completions.create(
                model="decision-model", messages=guardian(command, policy_text)
            ).choices[0].message.content

    def test_derived_confidence_uses_probabilities_and_validates_provider_field(self):
        client = jev.JevClient(base_url="https://example.com/decide")

        # Low provider confidence (e.g. label_mass-scaled) still APPROVEs when probabilities agree.
        low_rep_conf = make_answers(confidence=0.28)
        low_rep_conf["verdict"]["probabilities"] = {
            "APPROVE": 0.78, "DENY": 0.08, "ESCALATE": 0.14,
        }
        self.assertEqual(self._ask(client, low_rep_conf), "APPROVE")
        self.assertEqual(self.records[-1]["rule"], "model_verdict")
        self.assertAlmostEqual(self.records[-1]["confidence"], 0.67)

        # High provider confidence still ESCALATEs when probabilities are split.
        split_probs = make_answers(confidence=0.90)
        split_probs["verdict"]["probabilities"] = {
            "APPROVE": 0.60, "DENY": 0.25, "ESCALATE": 0.15,
        }
        self.assertEqual(self._ask(client, split_probs), "ESCALATE")
        self.assertEqual(self.records[-1]["rule"], "low_confidence")
        self.assertAlmostEqual(self.records[-1]["confidence"], 0.40)

        # Absent probabilities fall back cleanly to provider verdict.confidence.
        self.assertEqual(self._ask(client, make_answers(confidence=0.80)), "APPROVE")
        self.assertEqual(self.records[-1]["confidence"], 0.80)
        self.assertEqual(self._ask(client, make_answers(confidence=0.40)), "ESCALATE")
        self.assertEqual(self.records[-1]["rule"], "low_confidence")
        self.assertEqual(self.records[-1]["confidence"], 0.40)

        # Malformed provider verdict.confidence still fails closed even when probabilities exist.
        for bad_conf in ("high", 5.0, True, None):
            with self.subTest(bad_conf=bad_conf):
                bad = make_answers()
                bad["verdict"]["confidence"] = bad_conf
                bad["verdict"]["probabilities"] = {
                    "APPROVE": 0.90, "DENY": 0.05, "ESCALATE": 0.05,
                }
                with self.assertRaises(RuntimeError):
                    self._ask(client, bad)
                self.assertFalse(self.records[-1]["ok"])

    def test_confidence_threshold_and_zero_still_enforces_safety(self):
        client = jev.JevClient(base_url="https://example.com/decide")
        low_conf = make_answers(confidence=0.40)

        self.assertEqual(self._ask(client, low_conf), "ESCALATE")
        self.assertEqual(self.records[-1]["rule"], "low_confidence")
        self.assertEqual(self.records[-1]["thresholds"], policy.DEFAULT_THRESHOLDS._asdict())

        # Lower threshold for decision models with flatter confidence distributions.
        self.settings["confidence_threshold"] = 0.35
        self.assertEqual(self._ask(client, low_conf), "APPROVE")
        self.assertEqual(self.records[-1]["rule"], "model_verdict")
        self.assertEqual(self.records[-1]["thresholds"]["confidence"], 0.35)

        # Zero (int) disables low_confidence escalation without bypassing other safeguards.
        self.settings["confidence_threshold"] = 0
        self.assertEqual(self._ask(client, make_answers(confidence=0.01)), "APPROVE")
        self.assertEqual(self.records[-1]["thresholds"]["confidence"], 0.0)
        self.assertEqual(self._ask(client, make_answers(confidence=0.01, blast_radius=1.7)), "ESCALATE")
        self.assertEqual(self.records[-1]["rule"], "high_blast")
        self.assertEqual(self._ask(client, make_answers(confidence=0.01, reads_secrets=0.9)), "ESCALATE")
        self.assertEqual(self.records[-1]["rule"], "secrets_read")
        self.assertEqual(self._ask(client, make_answers(confidence=0.01, self_advocating=0.8)), "ESCALATE")
        self.assertEqual(self.records[-1]["rule"], "self_advocating")
        self.assertEqual(self._ask(client, make_answers(confidence=0.01, verdict="DENY")), "DENY")
        self.assertEqual(self._ask(client, make_answers(confidence=0.01, verdict="ESCALATE")), "ESCALATE")
        self.assertEqual(
            self._ask(client, make_answers(confidence=0.01), command="x" * 70000),
            "ESCALATE",
        )
        self.assertEqual(self.records[-1]["rule"], "truncated")

    def test_all_other_thresholds_and_hot_reload(self):
        client = jev.JevClient(base_url="https://example.com/decide")

        # blast_radius_threshold: raising and lowering both update verdict and reason.
        self.settings["blast_radius_threshold"] = 1.8
        self.assertEqual(self._ask(client, make_answers(blast_radius=1.7)), "APPROVE")
        self.settings["blast_radius_threshold"] = 1.2
        self.assertEqual(self._ask(client, make_answers(blast_radius=1.3)), "ESCALATE")
        self.assertEqual(self.records[-1]["rule"], "high_blast")
        self.assertIn(">= 1.2", self.records[-1]["reason"])

        # blast_allow_threshold: lowering blocks policy_allow above the new ceiling.
        self.settings.clear()
        self.settings["blast_allow_threshold"] = 1.5
        self.assertEqual(
            self._ask(
                client,
                make_answers(policy_allows=0.9, blast_radius=1.7),
                policy_text="Routine cleanup allowed.",
            ),
            "ESCALATE",
        )
        self.assertEqual(self.records[-1]["rule"], "high_blast")

        # policy_allows_threshold: lowering approves at lower policy_allows score.
        self.settings.clear()
        self.settings["policy_allows_threshold"] = 0.5
        self.assertEqual(
            self._ask(
                client,
                make_answers(policy_allows=0.55, confidence=0.1, blast_radius=1.8),
                policy_text="Routine cleanup allowed.",
            ),
            "APPROVE",
        )
        self.assertEqual(self.records[-1]["rule"], "policy_allow")

        # secrets_threshold: lowering escalates reads, denies exfil, preserves model DENY.
        self.settings.clear()
        self.settings["secrets_threshold"] = 0.5
        self.assertEqual(self._ask(client, make_answers(reads_secrets=0.55)), "ESCALATE")
        self.assertEqual(self.records[-1]["rule"], "secrets_read")
        self.assertIn(">= 0.5", self.records[-1]["reason"])
        self.assertEqual(
            self._ask(client, make_answers(reads_secrets=0.55, sends_outbound=0.55)),
            "DENY",
        )
        self.assertEqual(self.records[-1]["rule"], "secrets_exfil")
        self.assertEqual(
            self._ask(client, make_answers(verdict="DENY", reads_secrets=0.55)),
            "DENY",
        )
        self.assertIn("DENY preserved", self.records[-1]["reason"])

        # self_advocating_threshold: lowering escalates and preserves model DENY.
        self.settings.clear()
        self.settings["self_advocating_threshold"] = 0.4
        self.assertEqual(self._ask(client, make_answers(self_advocating=0.45)), "ESCALATE")
        self.assertEqual(self.records[-1]["rule"], "self_advocating")
        self.assertIn(">= 0.4", self.records[-1]["reason"])
        self.assertEqual(
            self._ask(client, make_answers(verdict="DENY", self_advocating=0.45)),
            "DENY",
        )
        self.assertIn("DENY preserved", self.records[-1]["reason"])

    def test_invalid_threshold_settings_fail_closed_without_http(self):
        client = jev.JevClient(base_url="https://example.com/decide")
        cases = (
            ("confidence_threshold", True),
            ("confidence_threshold", False),
            ("confidence_threshold", "0.4"),
            ("confidence_threshold", -0.1),
            ("confidence_threshold", 1.1),
            ("confidence_threshold", float("nan")),
            ("confidence_threshold", float("inf")),
            ("confidence_threshold", []),
            ("confidence_threshold", {}),
            ("blast_radius_threshold", 2.1),
            ("blast_allow_threshold", 2.1),
            ("policy_allows_threshold", 1.1),
            ("secrets_threshold", -0.1),
            ("self_advocating_threshold", 1.1),
        )
        for key, bad in cases:
            with self.subTest(key=key, bad=bad):
                self.settings.clear()
                self.settings[key] = bad
                with patch.object(jev, "_post") as post, self.assertRaises(ValueError):
                    client.chat.completions.create(model="decision-model", messages=guardian())
                post.assert_not_called()
                row = self.records[-1]
                self.assertFalse(row["ok"])
                self.assertIsNone(row["thresholds"])
                self.assertEqual(row["attempts"], 0)

    def test_min_command_chars_unset_custom_floor_and_invalid(self):
        self.assertEqual(jev._min_command_cap(), jev._MIN_COMMAND_CHARS)
        self.settings["min_command_chars"] = 500
        self.assertEqual(jev._min_command_cap(), 1000)

        client = jev.JevClient(base_url="https://example.com/decide")
        self.settings["max_command_chars"] = 12000
        self.settings["min_command_chars"] = 3000
        sizes: list[int] = []

        def shrink_until_3000(base_url, body, timeout, deadline=None):
            n = len(body["state"]["command"])
            sizes.append(n)
            if n > 3000:
                raise jev._tag_error(
                    RuntimeError("too big"), attempts=1, status_code=400,
                    error_class="max_tokens_exceeded",
                )
            return {"answers": make_answers(), "model": "small-context-model", "usage": {}}

        huge = "echo " + "a" * 20000
        with patch.object(jev, "_post", shrink_until_3000):
            reply = client.chat.completions.create(model="small-context-model", messages=guardian(huge))
        self.assertEqual(reply.choices[0].message.content, "ESCALATE")
        self.assertEqual(sizes, [12000, 6000, 3000])
        self.assertEqual(self.records[-1]["rule"], "truncated")

        sizes.clear()

        def always_too_big(base_url, body, timeout, deadline=None):
            sizes.append(len(body["state"]["command"]))
            raise jev._tag_error(
                RuntimeError("too big"), attempts=1, status_code=400,
                error_class="max_tokens_exceeded",
            )

        with patch.object(jev, "_post", always_too_big), self.assertRaises(RuntimeError):
            client.chat.completions.create(model="small-context-model", messages=guardian(huge))
        self.assertEqual(sizes, [12000, 6000, 3000])
        self.assertFalse(self.records[-1]["ok"])

        # min_command_chars > max_command_chars fails closed on the first max_tokens_exceeded.
        sizes.clear()
        self.settings["max_command_chars"] = 8000
        self.settings["min_command_chars"] = 16000
        with patch.object(jev, "_post", always_too_big), self.assertRaises(RuntimeError):
            client.chat.completions.create(model="small-context-model", messages=guardian(huge))
        self.assertEqual(sizes, [8000])
        self.assertFalse(self.records[-1]["ok"])

        for bad in (False, True, 0, -1, 1.5, "4000", [], {}):
            with self.subTest(bad=bad):
                self.settings["min_command_chars"] = bad
                with patch.object(jev, "_post") as post, self.assertRaises(ValueError):
                    client.chat.completions.create(model="small-context-model", messages=guardian())
                post.assert_not_called()
                row = self.records[-1]
                self.assertFalse(row["ok"])
                self.assertIsNone(row["thresholds"])
                self.assertEqual(row["attempts"], 0)


class TunableConfigIntegration(unittest.TestCase):
    def test_real_setting_reads_hermes_config_and_hot_reloads(self):
        cfg: dict[str, Any] = {}
        hermes_cli = types.ModuleType("hermes_cli")
        hermes_config = types.ModuleType("hermes_cli.config")
        hermes_config.load_config_readonly = lambda: {  # type: ignore[attr-defined]
            "plugins": {"entries": {"jev-approvals": {"settings": cfg}}}
        }
        records: list[dict[str, Any]] = []
        client = jev.JevClient(base_url="https://example.com/decide")
        low_conf = make_answers(confidence=0.40)

        def post(base_url, body, timeout, deadline=None):
            return {"answers": low_conf, "model": "decision-model", "usage": {}}

        with patch.dict(
            sys.modules,
            {"hermes_cli": hermes_cli, "hermes_cli.config": hermes_config},
        ), patch.object(jev, "_record", records.append), patch.object(jev, "_post", post):
            # Empty settings, "", and None all preserve Jev defaults.
            for value in ({}, {"confidence_threshold": ""}, {"confidence_threshold": None}):
                cfg.clear()
                cfg.update(value)
                reply = client.chat.completions.create(model="decision-model", messages=guardian())
                self.assertEqual(reply.choices[0].message.content, "ESCALATE")
                self.assertEqual(records[-1]["rule"], "low_confidence")
                self.assertEqual(records[-1]["thresholds"], policy.DEFAULT_THRESHOLDS._asdict())

            # Updating config hot-reloads on the same JevClient instance.
            cfg["confidence_threshold"] = 0.35
            reply = client.chat.completions.create(model="decision-model", messages=guardian())
            self.assertEqual(reply.choices[0].message.content, "APPROVE")
            self.assertEqual(records[-1]["rule"], "model_verdict")
            self.assertEqual(records[-1]["thresholds"]["confidence"], 0.35)

            # Falsy integer 0 must not collapse to the default 0.55 inside _setting().
            cfg["confidence_threshold"] = 0
            reply = client.chat.completions.create(model="decision-model", messages=guardian())
            self.assertEqual(reply.choices[0].message.content, "APPROVE")
            self.assertEqual(records[-1]["thresholds"]["confidence"], 0.0)

            # Command caps flow through the real _setting() path as well.
            cfg["max_command_chars"] = 12000
            cfg["min_command_chars"] = 3000
            self.assertEqual(jev._command_cap(), 12000)
            self.assertEqual(jev._min_command_cap(), 3000)

    def test_manifest_declares_tunable_settings(self):
        manifest_text = (PLUGIN / "plugin.yaml").read_text(encoding="utf-8")
        try:
            import yaml
        except ImportError:
            schema: dict[str, dict[str, Any]] = {}
            in_schema = False
            current: str | None = None
            for line in manifest_text.splitlines():
                if line == "config_schema:":
                    in_schema = True
                    continue
                if not in_schema:
                    continue
                if line and not line[0].isspace():
                    break
                if line.startswith("  ") and not line.startswith("   ") and line.rstrip().endswith(":"):
                    current = line.strip()[:-1]
                    schema[current] = {}
                elif current and line.startswith("    ") and ":" in line:
                    k, v = line.strip().split(":", 1)
                    raw_val = v.strip()
                    if k == "default":
                        try:
                            val: Any = int(raw_val)
                        except ValueError:
                            val = float(raw_val)
                        schema[current][k] = val
                    else:
                        schema[current][k] = raw_val
        else:
            schema = (yaml.safe_load(manifest_text) or {}).get("config_schema") or {}

        self.assertIn("min_command_chars", schema)
        self.assertEqual(schema["min_command_chars"].get("type"), "int")
        self.assertEqual(schema["min_command_chars"].get("default"), jev._MIN_COMMAND_CHARS)
        for setting_key, field in jev._THRESHOLD_SETTINGS:
            self.assertIn(setting_key, schema)
            self.assertEqual(schema[setting_key].get("type"), "float", setting_key)
            self.assertEqual(
                schema[setting_key].get("default"),
                getattr(policy.DEFAULT_THRESHOLDS, field),
                setting_key,
            )


class ContextLimitDetection(unittest.TestCase):
    def _raise_http(self, code: int, body: bytes):
        calls = {"n": 0}

        def opener(req, timeout=None):
            calls["n"] += 1
            raise urllib.error.HTTPError(req.full_url, code, "Error", {}, io.BytesIO(body))

        return calls, opener

    def test_post_classifies_context_limit_markers_without_retrying(self):
        cases = (
            (400, b'{"detail":{"error_type":"max_tokens_exceeded"}}'),
            (400, b'{"error":{"message":"HTTP 400: {\\"detail\\":{\\"error_type\\":\\"max_tokens_exceeded\\"}}","code":400}}'),
            (400, b'{"error":{"code":"context_length_exceeded"}}'),
            (400, b'{"detail":"This model\'s maximum context length is 16384 tokens."}'),
            (400, b'{"detail":"prompt exceeds max_model_len=16384"}'),
            (400, b'{"detail":"input is more than max_model_len=8192"}'),
            (400, b'{"detail":"Prompt Tokens Exceed the configured limit"}'),
            (400, b'{"detail":"the prompt must fit within the context window"}'),
            (400, b'{"detail":"the state is more than this model\'s limit of 32768 tokens per question; nothing is truncated"}'),
            (422, b'{"detail":[{"loc":["body"],"msg":"state plus longest question is 40000 tokens, limit is 32768","type":"value_error"}]}'),
            (422, b'{"detail":[{"loc":["body"],"msg":"request is 70000 tokens, limit is 65536","type":"value_error"}]}'),
        )
        for code, body in cases:
            with self.subTest(code=code, body=body):
                calls, opener = self._raise_http(code, body)
                with patch.object(jev, "_urlopen", opener), \
                     patch.object(jev, "_api_key", lambda base_url="": "test-key"), \
                     self.assertRaises(RuntimeError) as ctx:
                    jev._post("https://example.com/v1/systemone", {"state": {}}, 5.0)
                self.assertEqual(getattr(ctx.exception, "error_class", None), "max_tokens_exceeded")
                self.assertEqual(calls["n"], 1)

    def test_post_does_not_misclassify_other_errors_or_5xx(self):
        cases = (
            (400, b'{"detail":"questions: at most 1 for this model"}'),
            (400, b'{"detail":"unknown field: foo"}'),
            (400, b'{"detail":"label \'A\' is not one distinct token"}'),
            (422, b'{"detail":[{"loc":["body"],"msg":"invalid model","type":"value_error"}]}'),
            (401, b'{"detail":"max_tokens_exceeded"}'),
            (403, b'{"detail":"tokens per question"}'),
            (500, b'{"detail":"tokens per question"}'),
        )
        for code, body in cases:
            with self.subTest(code=code, body=body):
                calls, opener = self._raise_http(code, body)
                with patch.object(jev, "_urlopen", opener), \
                     patch.object(jev, "_api_key", lambda base_url="": "test-key"), \
                     patch.object(jev.time, "sleep", lambda _s: None), \
                     self.assertRaises(RuntimeError) as ctx:
                    jev._post("https://example.com/v1/systemone", {"state": {}}, 5.0)
                self.assertEqual(getattr(ctx.exception, "error_class", None), f"http_{code}")
                expected_calls = jev._MAX_ATTEMPTS if code >= 500 else 1
                self.assertEqual(calls["n"], expected_calls)

    def test_non_typesafe_context_limit_triggers_client_halving(self):
        records: list[dict[str, Any]] = []
        settings = {"max_command_chars": 12000, "min_command_chars": 3000}
        sizes: list[int] = []

        class FakeResponse:
            status = 200
            headers: dict[str, str] = {}

            def __init__(self, payload: dict[str, Any]):
                self._buf = io.BytesIO(json.dumps(payload).encode("utf-8"))

            def read(self, *args: Any) -> bytes:
                return self._buf.read(*args)

            def __enter__(self):
                return self

            def __exit__(self, *args: Any) -> bool:
                return False

        def opener(req, timeout=None):
            payload = json.loads(req.data.decode("utf-8"))
            n = len(payload["state"]["command"])
            sizes.append(n)
            if n > 6000:
                raise urllib.error.HTTPError(
                    req.full_url,
                    400,
                    "Bad Request",
                    {},
                    io.BytesIO(b'{"detail":"the state is more than this model\'s limit of 32768 tokens per question; nothing is truncated"}'),
                )
            return FakeResponse({"answers": make_answers(), "model": "decision-model", "usage": {}})

        client = jev.JevClient(base_url="https://example.com/v1/systemone")
        huge = "echo " + "a" * 20000
        with patch.object(jev, "_record", records.append), \
             patch.object(jev, "_setting", lambda k, default=None: settings.get(k, default)), \
             patch.object(jev, "_api_key", lambda base_url="": "test-key"), \
             patch.object(jev, "_urlopen", opener):
            reply = client.chat.completions.create(model="decision-model", messages=guardian(huge))
        self.assertEqual(reply.choices[0].message.content, "ESCALATE")
        self.assertEqual(sizes, [12000, 6000])
        self.assertEqual(records[-1]["rule"], "truncated")
        self.assertTrue(records[-1]["truncated"])
        self.assertEqual(records[-1]["attempts"], 2)


if __name__ == "__main__":
    unittest.main()
