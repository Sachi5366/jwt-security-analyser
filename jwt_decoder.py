"""
jwt_decoder.py
--------------
Decodes a JWT token into its three parts:
  header    - algorithm and token type
  payload   - claims (user data)
  signature - verification bytes

Does NOT verify the signature. This is intentional.
The purpose of this tool is to analyse what is INSIDE
the token, not to validate it.

JWT format:  base64url(header) . base64url(payload) . base64url(signature)
"""

import base64
import json


class JWTDecodeError(Exception):
    pass


def _pad(b64_string: str) -> str:
    """Add padding to base64url string so Python can decode it."""
    remainder = len(b64_string) % 4
    if remainder == 2:
        return b64_string + "=="
    elif remainder == 3:
        return b64_string + "="
    return b64_string


def _decode_part(part: str) -> dict:
    """Decode a single base64url-encoded JWT part into a dict."""
    try:
        padded = _pad(part.replace("-", "+").replace("_", "/"))
        decoded_bytes = base64.b64decode(padded)
        return json.loads(decoded_bytes.decode("utf-8"))
    except Exception as e:
        raise JWTDecodeError(f"Could not decode token part: {e}")


def decode_token(token: str) -> dict:
    """
    Split and decode a JWT token.

    Returns:
        {
            "header"    : dict,
            "payload"   : dict,
            "signature" : str   (raw base64url, not decoded)
            "raw_parts" : list  (the three original string parts)
        }

    Raises:
        JWTDecodeError if the token is malformed.
    """
    token = token.strip()

    parts = token.split(".")
    if len(parts) != 3:
        raise JWTDecodeError(
            f"Invalid JWT structure. Expected 3 parts separated by '.', "
            f"got {len(parts)} part(s)."
        )

    header_raw, payload_raw, signature_raw = parts

    header  = _decode_part(header_raw)
    payload = _decode_part(payload_raw)

    return {
        "header":    header,
        "payload":   payload,
        "signature": signature_raw,
        "raw_parts": parts,
    }
