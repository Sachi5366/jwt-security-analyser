# JWT Token Security Analyzer

A command-line tool that decodes any JWT token and scans it for real-world security vulnerabilities — the same class of bugs that caused major identity breaches.

Built to understand how JWT vulnerabilities work and how to detect them programmatically.

---

## Why JWT security matters

JWT (JSON Web Tokens) are used in almost every modern login system — SSO, OAuth, API authentication. A misconfigured JWT is one of the most common ways attackers gain unauthorized access to accounts and systems.

Real breaches caused by JWT vulnerabilities include the 2022 Uber breach and multiple identity provider bypasses where attackers exploited the `alg:none` attack to forge admin tokens.

---

## What this tool detects

| ID | Severity | Vulnerability |
|---|---|---|
| JWT-001 | CRITICAL | Algorithm None Attack — token accepts no signature |
| JWT-002 | MEDIUM | Weak Algorithm — HS256 symmetric signing |
| JWT-003 | HIGH | Missing Expiry — token never expires |
| JWT-004 | MEDIUM | Token Already Expired |
| JWT-005 | MEDIUM | Missing Issuer Claim — enables token replay attacks |
| JWT-006 | LOW | Missing Subject Claim |
| JWT-007 | HIGH | Sensitive Data in Payload — passwords, API keys, secrets |
| JWT-008 | CRITICAL | Empty Signature — token is unsigned |
| JWT-009 | HIGH | Potential Algorithm Confusion Attack |

Generates an overall risk score and letter grade (A through F).

---

## Sample output

```
========================================================
  JWT TOKEN SECURITY ANALYZER
========================================================

  DECODED TOKEN CONTENTS
  HEADER
    alg              : none
    typ              : JWT

  PAYLOAD
    sub              : admin
    role             : superuser

========================================================
  JWT SECURITY ANALYSIS REPORT
========================================================

  Overall Risk Score : 100 / 130
  Security Grade     : F  (Critical Risk)
  Issues Found       : 4

  [JWT-001] CRITICAL  --  Algorithm None Attack
  What   : Algorithm is set to 'none'. Any attacker can forge a token.
  Fix    : Never accept 'none' as a valid algorithm.

  [JWT-008] CRITICAL  --  Empty Signature
  What   : The token signature is empty. This token is not signed.
  Fix    : Reject all tokens with an empty signature.
```

---

## Project structure

```
jwt-security-analyzer/
  main.py                   Entry point and interactive CLI
  jwt_decoder.py            Decodes JWT without signature verification
  vulnerability_scanner.py  9 security checks with severity ratings
  report.py                 Risk scoring and formatted report output
  sample_tokens.py          4 pre-built tokens for testing and demo
  test_analyzer.py          36 unit tests, all passing
  README.md
```

---

## How to run

Requirements: Python 3.10 or above. No external libraries needed.

```bash
git clone https://github.com/YOUR_USERNAME/jwt-security-analyzer.git
cd jwt-security-analyzer

# Run the analyzer
python main.py

# Run tests
python test_analyzer.py
```

---

## Concepts demonstrated

- JWT structure (header, payload, signature) and base64url decoding
- Algorithm None attack and why it is critical
- Symmetric vs asymmetric signing (HS256 vs RS256)
- Token expiry, issuer, and subject claim validation
- Why JWT payloads must never contain sensitive data
- Severity scoring and risk grading
- Unit testing with 36 tests across all modules

---

## Disclaimer

This tool is for educational and defensive security purposes only. It does not bypass or crack any real JWT implementation. It only inspects tokens you provide.

---

## Author

Built by [Your Name] — CS student focused on identity security and authentication systems.
