#!/usr/bin/env python3
"""
Fail when a scan reports a scanner rule that has no canonical control and is not
listed in schema/unmapped-baseline.json.

WHY. When a scanner renames or renumbers a rule, the old mapping stops matching
and the finding silently leaves the report; the rule shows up only as "unmapped".
That list used to be printed and nothing more, so detection could shrink while
every build stayed green. The Go test
TestCommittedScannerOutputHasNoUnexpectedUnmappedRules guards the output committed
to the repository; this script guards the LIVE output of the daily workflows,
which is where an upstream rename actually appears.

Usage:  check-unmapped.py scan-result.json [schema/unmapped-baseline.json]

Exit codes:
  0  every unmapped rule is in the baseline (or there are none)
  1  at least one unmapped rule is new  (the drift this exists to find)
  2  could not determine the answer     -- NEVER silent
"""

import json
import re
import sys

LEADING_ZEROS = re.compile(r"([A-Z])0+(\d)")


def normalize(scanner, rule):
    """Same normalisation as canonical.NormalizeRuleID, so KSV-0020 == AVD-KSV0020."""
    s = rule.strip().upper()
    if "*" in s:
        return s
    if scanner == "trivy" and s.startswith("AVD-"):
        s = s[len("AVD-"):]
    return LEADING_ZEROS.sub(r"\1\2", s.replace("-", ""))


def load(path, what):
    try:
        with open(path, encoding="utf-8-sig") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        print(f"::error::cannot read {what} {path}: {e}")
        sys.exit(2)


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    scan = load(argv[1], "scan result")
    base = load(argv[2] if len(argv) > 2 else "schema/unmapped-baseline.json", "baseline")

    runs = (scan.get("metadata") or {}).get("scanner_runs")
    if not isinstance(runs, list):
        print("::error::scan result has no metadata.scanner_runs: cannot tell what was unmapped")
        return 2

    known = {s: {normalize(s, r) for r in rules} for s, rules in base.items()}
    fresh = {}
    total = 0
    for run in runs:
        scanner = run.get("scanner", "?")
        for rule in run.get("unmapped_rules") or []:
            total += 1
            if normalize(scanner, rule) not in known.get(scanner, set()):
                fresh.setdefault(scanner, []).append(rule)

    print(f"unmapped rules seen: {total}")
    if not fresh:
        print("every unmapped rule is in the baseline")
        return 0
    for scanner, rules in sorted(fresh.items()):
        joined = ", ".join(sorted(rules))
        print(f"::error::{scanner}: rule(s) with no canonical control and not in the baseline: {joined}")
    print("A scanner may have renamed or renumbered a rule, so a finding that used to be\n"
          "reported is now dropped. Map the rule in schema/canonical-controls.yaml, or add\n"
          "it to schema/unmapped-baseline.json WITH a reason once you have decided it\n"
          "should stay unmapped.")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
