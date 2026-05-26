"""
report.py
---------
Prints a formatted security report from the scan findings.
Calculates an overall risk score and grades the token.
"""

from datetime import datetime

SEVERITY_ORDER  = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_POINTS = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 10, "LOW": 5, "INFO": 0}


def _divider(char="-", length=56):
    print(char * length)


def _grade(score: int) -> tuple:
    """Return (letter_grade, label) based on risk score."""
    if score == 0:
        return "A", "Secure"
    elif score <= 10:
        return "B", "Minor Issues"
    elif score <= 30:
        return "C", "Moderate Risk"
    elif score <= 60:
        return "D", "High Risk"
    else:
        return "F", "Critical Risk"


def print_decoded_token(decoded: dict):
    _divider("=")
    print("  DECODED TOKEN CONTENTS")
    _divider("=")

    print("\n  HEADER")
    _divider()
    for k, v in decoded["header"].items():
        print(f"    {k:<16} : {v}")

    print("\n  PAYLOAD")
    _divider()
    for k, v in decoded["payload"].items():
        print(f"    {k:<16} : {v}")

    print(f"\n  SIGNATURE")
    _divider()
    sig = decoded["signature"]
    preview = sig[:40] + "..." if len(sig) > 40 else sig if sig else "(empty)"
    print(f"    {preview}")
    print()


def print_report(findings: list, decoded: dict):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # ── Calculate risk score ──────────────────────────────────────────────────
    risk_score = sum(
        SEVERITY_POINTS[f["severity"]]
        for f in findings
        if not f["passed"]
    )
    grade, label = _grade(risk_score)

    failed   = [f for f in findings if not f["passed"]]
    passed   = [f for f in findings if f["passed"]]

    # Sort failed findings by severity
    failed.sort(key=lambda x: SEVERITY_ORDER[x["severity"]])

    _divider("=")
    print("  JWT SECURITY ANALYSIS REPORT")
    print(f"  Generated : {now}")
    _divider("=")

    print(f"\n  Overall Risk Score : {risk_score} / 130")
    print(f"  Security Grade     : {grade}  ({label})")
    print(f"  Checks Run         : {len(findings)}")
    print(f"  Issues Found       : {len(failed)}")
    print(f"  Checks Passed      : {len(passed)}")

    # ── Failed findings ───────────────────────────────────────────────────────
    if failed:
        print()
        _divider("=")
        print("  VULNERABILITIES FOUND")
        _divider("=")

        for f in failed:
            sev   = f["severity"]
            print()
            print(f"  [{f['id']}] {sev}  --  {f['title']}")
            _divider()
            print(f"  What   : {f['detail']}")
            print(f"  Fix    : {f['fix']}")

    # ── Passed findings ───────────────────────────────────────────────────────
    print()
    _divider("=")
    print("  CHECKS PASSED")
    _divider("=")
    for f in passed:
        print(f"  [OK]  {f['id']}  {f['title']}")

    # ── Summary recommendation ────────────────────────────────────────────────
    print()
    _divider("=")
    print("  RECOMMENDATION")
    _divider("=")

    critical_count = sum(1 for f in failed if f["severity"] == "CRITICAL")
    high_count     = sum(1 for f in failed if f["severity"] == "HIGH")

    if critical_count > 0:
        print(f"""
  This token has {critical_count} CRITICAL issue(s).
  Do not use this token in any production system.
  A critical vulnerability means an attacker can forge, modify,
  or reuse this token without knowing the signing secret.
""")
    elif high_count > 0:
        print(f"""
  This token has {high_count} HIGH severity issue(s).
  The token can be used but carries significant risk.
  Address the HIGH findings before deploying to production.
""")
    elif len(failed) > 0:
        print("""
  This token has minor issues. Review the findings above
  and apply the fixes before production use.
""")
    else:
        print("""
  This token passed all checks. No vulnerabilities detected.
  Continue to rotate tokens regularly and monitor for abuse.
""")

    _divider("=")
    print("  End of report.")
    _divider("=")
    print()
