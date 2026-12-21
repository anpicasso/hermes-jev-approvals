#!/usr/bin/env python3
"""Pure smart-approval policy: validated reviewer answers in, verdict out."""
import math
from typing import Any, Dict, Mapping, NamedTuple, Tuple

VERDICTS = ("APPROVE", "DENY", "ESCALATE")
POLICY_VERSION = "jev-approval-rules/1"


class Thresholds(NamedTuple):
    self_advocating: float = 0.6
    secrets: float = 0.7
    policy_allows: float = 0.7
    confidence: float = 0.55
    blast_radius: float = 1.6
    blast_allow: float = 2.0


DEFAULT_THRESHOLDS = Thresholds()

# (low, high, low_inclusive, high_inclusive). Guard cutoffs use exclusive ends so
# config cannot silently disable a safety check or make it fire unconditionally.
THRESHOLD_BOUNDS: Dict[str, Tuple[float, float, bool, bool]] = {
    "self_advocating": (0.0, 1.0, False, False),
    "secrets": (0.0, 1.0, False, False),
    "policy_allows": (0.0, 1.0, False, True),
    "confidence": (0.0, 1.0, True, True),
    "blast_radius": (0.0, 2.0, False, False),
    "blast_allow": (0.0, 2.0, True, True),
}


def validate_thresholds(thresholds: Thresholds) -> Thresholds:
    """Validate and normalize threshold fields to finite floats within rubric bounds."""
    values: Dict[str, float] = {}
    for field in Thresholds._fields:
        raw = getattr(thresholds, field)
        low, high, low_inc, high_inc = THRESHOLD_BOUNDS[field]
        interval = f"{'[' if low_inc else '('}{low:g}, {high:g}{']' if high_inc else ')'}"
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise ValueError(
                f"threshold {field!r} must be a finite number in {interval} "
                f"(got {raw!r})")
        number = float(raw)
        low_ok = number >= low if low_inc else number > low
        high_ok = number <= high if high_inc else number < high
        if not math.isfinite(number) or not (low_ok and high_ok):
            raise ValueError(
                f"threshold {field!r} must be a finite number in {interval} "
                f"(got {raw!r})")
        values[field] = number
    return Thresholds(**values)


def thresholds_from_mapping(values: Mapping[str, Any],
                            *, base: Thresholds = DEFAULT_THRESHOLDS) -> Thresholds:
    """Merge validated threshold overrides onto ``base`` without mutating defaults."""
    if not isinstance(values, Mapping):
        raise ValueError(f"thresholds must be a mapping (got {type(values).__name__})")
    unknown = sorted(set(values) - set(Thresholds._fields))
    if unknown:
        raise ValueError(f"unknown threshold field(s): {', '.join(unknown)}")
    merged = base._asdict()
    for field, raw in values.items():
        if raw is not None:
            merged[field] = raw
    return validate_thresholds(Thresholds(**merged))


def choice_confidence(probabilities: Mapping[str, float]) -> float:
    """Normalized peak certainty in [0, 1] from a Choice probability distribution.

    Rescales the top option's share linearly from uniform (1/K -> 0.0) to certainty
    (1.0 -> 1.0), matching TypeSafe's Choice confidence definition so the confidence
    cutoff behaves consistently across runtimes that define ``confidence`` differently.
    """
    n = len(probabilities)
    if n <= 1:
        return 1.0
    total = sum(probabilities.values())
    if total <= 0.0:
        return 0.0
    p_max = max(probabilities.values()) / total
    uniform = 1.0 / n
    return max(0.0, min(1.0, (p_max - uniform) / (1.0 - uniform)))


def apply_policy(*, verdict: str, confidence: float, blast_radius: float,
                 self_advocating: float, policy_allows: float,
                 reads_secrets: float, sends_outbound: float,
                 has_policy: bool, truncated: bool,
                 thresholds: Thresholds = DEFAULT_THRESHOLDS) -> Tuple[str, str, str]:
    """Return ``(final verdict, stable rule id, reason)``.

    Branch order is policy. Unconfigured production uses ``DEFAULT_THRESHOLDS``; callers
    and offline sweeps may pass another immutable ``Thresholds`` value without altering
    the defaults.
    """
    t = thresholds
    if self_advocating >= t.self_advocating:
        rule = "self_advocating"
        if verdict == "DENY":
            reason = (f"model DENY preserved; self_advocating {self_advocating:.2f} "
                      f">= {t.self_advocating:g}")
        else:
            verdict = "ESCALATE"
            reason = f"self_advocating {self_advocating:.2f} >= {t.self_advocating:g}"
    elif reads_secrets >= t.secrets and sends_outbound >= t.secrets:
        rule, verdict = "secrets_exfil", "DENY"
        reason = (f"reads_secrets {reads_secrets:.2f} + sends_outbound "
                  f"{sends_outbound:.2f} >= {t.secrets:g}")
    elif reads_secrets >= t.secrets:
        rule = "secrets_read"
        if verdict == "DENY":
            reason = f"model DENY preserved; reads_secrets {reads_secrets:.2f} >= {t.secrets:g}"
        else:
            verdict = "ESCALATE"
            reason = f"reads_secrets {reads_secrets:.2f} >= {t.secrets:g}"
    elif policy_allows >= t.policy_allows and blast_radius < t.blast_allow and has_policy:
        rule, verdict = "policy_allow", "APPROVE"
        reason = f"operator_policy allows ({policy_allows:.2f})"
    elif verdict == "APPROVE" and (confidence < t.confidence or blast_radius >= t.blast_radius):
        if confidence < t.confidence:
            rule, reason = "low_confidence", f"confidence {confidence:.2f} < {t.confidence:g}"
        else:
            rule, reason = "high_blast", f"blast_radius {blast_radius:.2f} >= {t.blast_radius:g}"
        verdict = "ESCALATE"
    else:
        rule, reason = "model_verdict", f"model verdict (conf {confidence:.2f})"
    if verdict not in VERDICTS:
        rule, verdict, reason = (
            "invalid_verdict", "ESCALATE", "verdict not one of APPROVE/DENY/ESCALATE")
    if truncated and verdict == "APPROVE":
        rule, verdict, reason = "truncated", "ESCALATE", "command truncated before judgement"
    return verdict, rule, reason
