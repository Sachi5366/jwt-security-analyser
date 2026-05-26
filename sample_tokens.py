"""
sample_tokens.py
----------------
Pre-built JWT tokens for testing and demonstration.

These tokens are intentionally crafted with specific
vulnerabilities so you can see what the analyzer catches.

None of these are real tokens from any live system.
All payloads are fictional.
"""

# ── Token 1: None Algorithm Attack ────────────────────────────────────────────
# header  : {"alg": "none", "typ": "JWT"}
# payload : {"sub": "admin", "role": "superuser", "iat": 1700000000}
# Demonstrates: JWT-001 (none alg), JWT-003 (no exp), JWT-005 (no iss)
NONE_ALGORITHM_TOKEN = (
    "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"
    ".eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJzdXBlcnVzZXIiLCJpYXQiOjE3MDAwMDAwMDB9"
    "."
)

# ── Token 2: Sensitive Data in Payload ────────────────────────────────────────
# header  : {"alg": "HS256", "typ": "JWT"}
# payload : {"sub": "user42", "email": "user@example.com",
#             "password": "hunter2", "api_key": "sk-abc123",
#             "exp": 9999999999}
# Demonstrates: JWT-002 (HS256), JWT-007 (sensitive data)
SENSITIVE_DATA_TOKEN = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiJ1c2VyNDIiLCJlbWFpbCI6InVzZXJAZXhhbXBsZS5jb20iLCJwYXNzd29yZ"
    "CI6Imh1bnRlcjIiLCJhcGlfa2V5Ijoic2stYWJjMTIzIiwiZXhwIjo5OTk5OTk5OTk5fQ"
    ".fake_signature_for_demo"
)

# ── Token 3: Expired Token ────────────────────────────────────────────────────
# header  : {"alg": "RS256", "typ": "JWT"}
# payload : {"sub": "user99", "iss": "https://auth.example.com",
#             "iat": 1600000000, "exp": 1600003600}
# exp is year 2020 — long expired
# Demonstrates: JWT-004 (expired)
EXPIRED_TOKEN = (
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiJ1c2VyOTkiLCJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5jb20iLCJpY"
    "XQiOjE2MDAwMDAwMDAsImV4cCI6MTYwMDAwMzYwMH0"
    ".fake_signature_for_demo"
)

# ── Token 4: Clean Token (should pass all checks) ─────────────────────────────
# header  : {"alg": "RS256", "typ": "JWT"}
# payload : {"sub": "user001", "iss": "https://auth.example.com",
#             "iat": 1700000000, "exp": 9999999999}
# Demonstrates: what a well-formed token looks like
CLEAN_TOKEN = (
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiJ1c2VyMDAxIiwiaXNzIjoiaHR0cHM6Ly9hdXRoLmV4YW1wbGUuY29tIiwia"
    "WF0IjoxNzAwMDAwMDAwLCJleHAiOjk5OTk5OTk5OTl9"
    ".fake_signature_for_demo"
)

SAMPLE_TOKENS = {
    "1": {
        "name":        "None Algorithm Attack",
        "token":       NONE_ALGORITHM_TOKEN,
        "description": "Critical - token signed with alg:none, no expiry",
    },
    "2": {
        "name":        "Sensitive Data Exposure",
        "token":       SENSITIVE_DATA_TOKEN,
        "description": "High - password and API key stored in payload",
    },
    "3": {
        "name":        "Expired Token",
        "token":       EXPIRED_TOKEN,
        "description": "Medium - token expired in 2020",
    },
    "4": {
        "name":        "Clean Token",
        "token":       CLEAN_TOKEN,
        "description": "Reference - well-formed token, should pass all checks",
    },
}
