#!/usr/bin/env python3
"""cf_workers_ai_run data-lane dialect, offline: boolean switch (plugin setting or
env fallback), base_url as the run endpoint, flat body, {state, result} unwrap,
collect-log header, native dialect untouched when off. No network, no live config.
"""
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import tempfile

os.environ["JEV_APPROVAL_LOG"] = str(pathlib.Path(tempfile.mkdtemp()) / "cf_run.jsonl")

_HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("tsj_cf_run", _HERE.parent / "__init__.py")
assert spec and spec.loader
jev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jev)

failures = []


def check(name, cond):
    if cond:
        print(f"ok  {name}")
    else:
        failures.append(name)
        print(f"FAIL {name}")


real_setting = jev._setting


def fake_setting(value):
    def _s(key, default=None):
        return default if key != "cf_workers_ai_run" else value
    return _s


# --- switch resolution --- (unset baseline is a stub: the dev box may already
# configure cf_workers_ai_run in its real config)
jev._setting = fake_setting(None)
os.environ.pop("CF_WORKERS_AI_RUN", None)
check("off by default", jev._cf_run() is False)
jev._setting = fake_setting(True)
check("config.yaml setting wins", jev._cf_run() is True)
jev._setting = fake_setting(None)
os.environ["CF_WORKERS_AI_RUN"] = "1"
check("env fallback", jev._cf_run() is True)
os.environ["CF_WORKERS_AI_RUN"] = "0"
check("env off", jev._cf_run() is False)
os.environ.pop("CF_WORKERS_AI_RUN", None)

# --- request shape ---
WRAPPED = {"state": "Completed", "result": {"model": "jev-1.13.0",
           "answers": {"verdict": {"choice": "DENY", "confidence": 0.9}},
           "usage": {"input_tokens": 10, "output_tokens": 2}}}
captured = {}


class Resp(io.BytesIO):
    status = 200
    headers = {}


def fake_urlopen(req, timeout):
    captured["url"] = req.full_url
    captured["headers"] = {k.lower(): v for k, v in req.header_items()}
    captured["body"] = json.loads(req.data)
    return contextlib.nullcontext(Resp(json.dumps(WRAPPED).encode()))


jev._urlopen = fake_urlopen
jev._api_key = lambda base_url="": "testkey"
jev._setting = fake_setting(True)
RUN_URL = "https://gw.example/workers-ai/run/typesafe/jev"
body = {"model": "typesafe/jev", "state": {"command": "rm -rf /"},
        "questions": {"verdict": {"type": "choice",
                                  "criteria": {"DENY": "x", "APPROVE": "y"}}}}
out = jev._post(RUN_URL, body, 10.0)

check("posts to base_url as-is", captured["url"] == RUN_URL)
check("model stripped from body", "model" not in captured["body"])
check("state/questions kept", set(captured["body"]) == {"state", "questions"})
check("collect-log suppression", captured["headers"].get("cf-aig-collect-log") == "false")
check("wrapped answer unwrapped", out.get("answers") == WRAPPED["result"]["answers"])

# native dialect untouched when the switch is off
jev._setting = fake_setting(False)
WRAP = {"answers": {"verdict": {"choice": "APPROVE"}}}
jev._urlopen = lambda req, timeout: (
    captured.update(url=req.full_url, body=json.loads(req.data), headers={}),
    contextlib.nullcontext(Resp(json.dumps(WRAP).encode())))[1]
jev._post(jev.DEFAULT_BASE_URL, body, 10.0)
check("native: model kept", captured["body"].get("model") == "typesafe/jev")
check("native: route appended", captured["url"].endswith("/systemone"))
check("native: no cf header", "cf-aig-collect-log" not in captured["headers"])

# --- unwrap edges ---
check("unwrap passes plain answers through",
      jev._cf_unwrap({"answers": {"a": 1}}) == {"answers": {"a": 1}})
check("unwrap passes errors through", jev._cf_unwrap({"error": {"code": 7003}}) == {"error": {"code": 7003}})

client = jev.JevClient.__new__(jev.JevClient)
jev._setting = fake_setting(True)
check("default model is catalog alias", client._default_model() == "typesafe/jev")

# --- catalog: a run endpoint has no /models to list, so the switch must
# short-circuit the probe ---
def _no_probe(*a, **k):
    raise AssertionError("fetch_decision_models must not be called when cf run is on")

jev.fetch_decision_models = _no_probe
profile = jev._build_profile()
check("cf: catalog skips the /models probe", profile.fetch_models(base_url=RUN_URL) == ["typesafe/jev"])


def _listed(*a, **k):
    return ["listed"]


jev.fetch_decision_models = _listed
jev._setting = fake_setting(None)
os.environ.pop("CF_WORKERS_AI_RUN", None)
check("native: catalog still probes", profile.fetch_models(base_url=RUN_URL) == ["listed"])

print("FAILURES:", failures if failures else "none")
raise SystemExit(1 if failures else 0)
