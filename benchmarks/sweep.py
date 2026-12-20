#!/usr/bin/env python3
"""Counterfactual threshold sweeps over decision logs; stdout only, never applied."""
import argparse
import collections
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "plugin"))
import jev_policy  # noqa: E402
from jevlog import read_rows  # noqa: E402
from logstats import _inputs, _row_thresholds  # noqa: E402

CANDIDATES = {
    "confidence": (0.25, 0.35, 0.45, 0.50, 0.55, 0.60, 0.65),
    "blast_radius": (1.2, 1.4, 1.6, 1.8),
    "blast_allow": (1.6, 1.8, 2.0),
    "policy_allows": (0.5, 0.6, 0.7, 0.8),
    "secrets": (0.5, 0.6, 0.7, 0.8),
    "self_advocating": (0.5, 0.6, 0.7),
}


def _playable_rows(rows):
    playable = []
    invalid_thresholds = 0
    for row in rows:
        inputs = _inputs(row)
        if not inputs:
            continue
        try:
            row_t = _row_thresholds(row)
        except ValueError:
            invalid_thresholds += 1
            continue
        playable.append((row, inputs, row_t))
    return playable, invalid_thresholds


def _validate_values(field, values):
    validated = []
    for raw in values:
        number = jev_policy.thresholds_from_mapping({field: raw})
        validated.append(getattr(number, field))
    return validated


def sweep(rows, field, values):
    playable, _ = _playable_rows(rows)
    baseline = [jev_policy.apply_policy(**inputs, thresholds=row_t)[:2]
                for _, inputs, row_t in playable]
    results = []
    for value in values:
        changes = collections.Counter()
        rule_changes = 0
        for (_, inputs, row_t), old in zip(playable, baseline):
            thresholds = row_t._replace(**{field: float(value)})
            new = jev_policy.apply_policy(**inputs, thresholds=thresholds)[:2]
            if new[0] != old[0]:
                changes[f"{old[0]}->{new[0]}"] += 1
            rule_changes += new[1] != old[1]
        results.append((float(value), sum(changes.values()), rule_changes, dict(changes)))
    return len(playable), results


def _self_check():
    row = dict(ok=True, raw_verdict="APPROVE", verdict="ESCALATE", rule="low_confidence",
               confidence=0.50, blast_radius=0.1, self_advocating=0.01,
               policy_allows=0.01, reads_secrets=0.01, sends_outbound=0.01,
               has_policy=False, truncated=False)
    n, results = sweep([row], "confidence", (0.45, 0.55))
    assert n == 1 and results[0][3] == {"ESCALATE->APPROVE": 1} and results[1][1] == 0
    tuned = dict(row, confidence=0.40, verdict="ESCALATE", rule="high_blast",
                 blast_radius=1.3, thresholds={"confidence": 0.35, "blast_radius": 1.2})
    corrupt = dict(row, thresholds={"confidence": 9.0})
    n, results = sweep([tuned, corrupt], "confidence", (0.35, 0.45))
    assert n == 1 and results[0][1] == 0 and results[1][1] == 0
    n, results = sweep([tuned, corrupt], "blast_radius", (1.2, 1.4))
    assert n == 1 and results[0][1] == 0 and results[1][3] == {"ESCALATE->APPROVE": 1}
    try:
        main(["--field", "confidence", "--values", "5"])
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("--values 5 should be rejected")
    print("sweep self-check: ok")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path")
    parser.add_argument("--field", choices=tuple(CANDIDATES) + ("all",), default="all")
    parser.add_argument("--values", help="comma-separated values; requires one --field")
    parser.add_argument("--self-check", action="store_true")
    args = parser.parse_args(argv)
    if args.self_check:
        return _self_check()
    if args.values and args.field == "all":
        parser.error("--values requires one --field")
    if args.values:
        try:
            raw_values = [float(value) for value in args.values.split(",")]
            parsed_values = _validate_values(args.field, raw_values)
        except ValueError as exc:
            parser.error(str(exc))
    else:
        parsed_values = None
    loaded, errors = read_rows(args.path)
    rows = [row for _, row in loaded]
    _, invalid_thresholds = _playable_rows(rows)
    fields = CANDIDATES if args.field == "all" else (args.field,)
    for field in fields:
        values = parsed_values if parsed_values is not None else CANDIDATES[field]
        count, results = sweep(rows, field, values)
        print(f"{field} (setting: {field}_threshold) replayable={count}")
        for value, changed, rule_changes, directions in results:
            marker = " (default)" if value == getattr(jev_policy.DEFAULT_THRESHOLDS, field) else ""
            print(f"  {value:g}{marker}: verdict_changes={changed} rule_changes={rule_changes} "
                  f"directions={directions}")
    if invalid_thresholds:
        print(f"invalid_thresholds_skipped={invalid_thresholds}", file=sys.stderr)
    if errors:
        print(f"schema_errors={len(errors)}", file=sys.stderr)
    print("read-only: no threshold was applied")
    return 1 if errors or invalid_thresholds else 0


if __name__ == "__main__":
    raise SystemExit(main())
