"""
test_analyzer.py
----------------
Unit tests for the JWT Security Analyzer.
Run with: python test_analyzer.py
"""

from jwt_decoder import decode_token, JWTDecodeError
from vulnerability_scanner import (
    check_none_algorithm,
    check_weak_algorithm,
    check_missing_expiry,
    check_token_expired,
    check_sensitive_data,
    check_empty_signature,
    check_missing_issuer,
    check_missing_subject,
    run_all_checks,
)
from sample_tokens import NONE_ALGORITHM_TOKEN, CLEAN_TOKEN, EXPIRED_TOKEN


PASS = 0
FAIL = 0


def test(description: str, condition: bool):
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"  [PASS]  {description}")
    else:
        FAIL += 1
        print(f"  [FAIL]  {description}")


print("\n-- JWT Decoder Tests ---------------------------------------")

# Valid token decoding
decoded_clean = decode_token(CLEAN_TOKEN)
test("Clean token decodes successfully",          decoded_clean is not None)
test("Header contains alg field",                "alg" in decoded_clean["header"])
test("Payload contains sub field",               "sub" in decoded_clean["payload"])
test("Signature is extracted",                   decoded_clean["signature"] != "")
test("Raw parts has 3 elements",                 len(decoded_clean["raw_parts"]) == 3)

# None algorithm token
decoded_none = decode_token(NONE_ALGORITHM_TOKEN)
test("None-alg token decodes successfully",      decoded_none is not None)
test("None-alg header shows alg=none",           decoded_none["header"].get("alg") == "none")
test("None-alg signature is empty",              decoded_none["signature"] == "")

# Malformed token
try:
    decode_token("not.a.valid.jwt.token.at.all")
    test("Malformed token raises JWTDecodeError", False)
except JWTDecodeError:
    test("Malformed token raises JWTDecodeError", True)

try:
    decode_token("onlyonepart")
    test("Single-part token raises JWTDecodeError", False)
except JWTDecodeError:
    test("Single-part token raises JWTDecodeError", True)


print("\n-- Vulnerability Scanner Tests -----------------------------")

# None algorithm
result = check_none_algorithm({"alg": "none"})
test("none alg detected as vulnerability",       not result["passed"])
test("none alg severity is CRITICAL",            result["severity"] == "CRITICAL")

result = check_none_algorithm({"alg": "RS256"})
test("RS256 alg passes none check",              result["passed"])

result = check_none_algorithm({"alg": "NONE"})
test("NONE (uppercase) also detected",           not result["passed"])

# Weak algorithm
result = check_weak_algorithm({"alg": "HS256"})
test("HS256 detected as weak",                   not result["passed"])
test("HS256 severity is MEDIUM",                 result["severity"] == "MEDIUM")

result = check_weak_algorithm({"alg": "RS256"})
test("RS256 passes weak algorithm check",        result["passed"])

# Missing expiry
result = check_missing_expiry({})
test("Missing exp detected",                     not result["passed"])
test("Missing exp severity is HIGH",             result["severity"] == "HIGH")

result = check_missing_expiry({"exp": 9999999999})
test("Present exp passes check",                 result["passed"])

# Expired token
result = check_token_expired({"exp": 1000000000})  # year 2001
test("Old token detected as expired",            not result["passed"])

result = check_token_expired({"exp": 9999999999})
test("Future token passes expiry check",         result["passed"])

result = check_token_expired({})
test("No exp returns INFO passed=True",          result["passed"])

# Sensitive data
result = check_sensitive_data({"password": "hunter2"})
test("Password in payload detected",             not result["passed"])
test("Sensitive data severity is HIGH",          result["severity"] == "HIGH")

result = check_sensitive_data({"api_key": "abc"})
test("api_key in payload detected",              not result["passed"])

result = check_sensitive_data({"sub": "user1", "email": "a@b.com"})
test("Clean payload passes sensitive check",     result["passed"])

# Empty signature
result = check_empty_signature("")
test("Empty signature detected as CRITICAL",     not result["passed"])
test("Empty signature severity is CRITICAL",     result["severity"] == "CRITICAL")

result = check_empty_signature("abc123")
test("Non-empty signature passes check",         result["passed"])

# Missing issuer
result = check_missing_issuer({})
test("Missing iss detected",                     not result["passed"])

result = check_missing_issuer({"iss": "https://auth.example.com"})
test("Present iss passes check",                 result["passed"])

# Missing subject
result = check_missing_subject({})
test("Missing sub detected",                     not result["passed"])

result = check_missing_subject({"sub": "user1"})
test("Present sub passes check",                 result["passed"])

# Full scan
all_findings = run_all_checks(decoded_none)
test("Full scan returns 9 findings",             len(all_findings) == 9)

critical = [f for f in all_findings if f["severity"] == "CRITICAL" and not f["passed"]]
test("None-alg token has at least 1 CRITICAL",   len(critical) >= 1)

print(f"\n-- Results: {PASS} passed, {FAIL} failed ------------------\n")
