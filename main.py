"""
main.py
-------
JWT Security Analyzer
Entry point and interactive CLI.

Run with:
    python main.py
"""

import sys
from jwt_decoder import decode_token, JWTDecodeError
from vulnerability_scanner import run_all_checks
from report import print_decoded_token, print_report
from sample_tokens import SAMPLE_TOKENS


def print_header():
    print()
    print("=" * 56)
    print("  JWT TOKEN SECURITY ANALYZER")
    print("  Detects vulnerabilities in JSON Web Tokens")
    print("=" * 56)
    print()
    print("  What this tool checks:")
    print("    - Algorithm None Attack         (CRITICAL)")
    print("    - Weak Signing Algorithm        (MEDIUM)")
    print("    - Missing Expiry Claim          (HIGH)")
    print("    - Expired Token                 (MEDIUM)")
    print("    - Missing Issuer / Subject      (MEDIUM / LOW)")
    print("    - Sensitive Data in Payload     (HIGH)")
    print("    - Empty Signature               (CRITICAL)")
    print("    - Algorithm Confusion Attack    (HIGH)")
    print()
    print("-" * 56)
    print()


def get_token_from_user() -> str:
    print("  OPTIONS")
    print("-" * 56)
    print("  1  Paste your own JWT token")
    print("  2  Use a sample vulnerable token (for demo)")
    print()

    while True:
        choice = input("  Choose [1 / 2] : ").strip()
        if choice in ("1", "2"):
            break
        print("  Please enter 1 or 2.")

    if choice == "1":
        print()
        print("  Paste your JWT token below and press Enter:")
        print("  (Format: xxxxx.yyyyy.zzzzz)")
        print()
        token = input("  Token : ").strip()
        return token

    # Sample token menu
    print()
    print("  SAMPLE TOKENS")
    print("-" * 56)
    for key, info in SAMPLE_TOKENS.items():
        print(f"  {key}  {info['name']}")
        print(f"     {info['description']}")
        print()

    while True:
        choice = input("  Select sample [1 / 2 / 3 / 4] : ").strip()
        if choice in SAMPLE_TOKENS:
            break
        print("  Please enter 1, 2, 3, or 4.")

    selected = SAMPLE_TOKENS[choice]
    print(f"\n  Selected: {selected['name']}\n")
    return selected["token"]


def run():
    print_header()

    while True:
        token = get_token_from_user()

        if not token:
            print("\n  No token entered. Please try again.\n")
            continue

        print()
        try:
            decoded = decode_token(token)
        except JWTDecodeError as e:
            print(f"  [ERROR] Could not decode token: {e}")
            print("  Make sure the token has the format: header.payload.signature\n")
            retry = input("  Try another token? [Y / N] : ").strip().upper()
            if retry != "Y":
                break
            print()
            continue

        print_decoded_token(decoded)

        findings = run_all_checks(decoded)
        print_report(findings, decoded)

        print()
        again = input("  Analyze another token? [Y / N] : ").strip().upper()
        if again != "Y":
            break
        print()

    print("\n  Exiting. Goodbye.\n")


if __name__ == "__main__":
    try:
        run()
    except KeyboardInterrupt:
        print("\n\n  Interrupted. Exiting.\n")
        sys.exit(0)
