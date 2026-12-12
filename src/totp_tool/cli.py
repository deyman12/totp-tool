"""TOTP Tool CLI (RFC 4226/6238)."""
import argparse
import base64
import getpass
import hashlib
import hmac
import secrets
import struct
import sys
import time
import urllib.parse


def hotp(secret: bytes, counter: int, digits: int = 6,
         algorithm: str = "sha1") -> str:
    digest = hmac.new(secret,
                      struct.pack(">Q", counter),
                      getattr(hashlib, algorithm)).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I",
                         digest[offset:offset + 4])[0] \
        & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def totp(secret: bytes, at: float = None, period: int = 30,
         digits: int = 6, algorithm: str = "sha1") -> str:
    at = time.time() if at is None else at
    return hotp(secret, int(at // period), digits,
                algorithm)


def decode_secret(text: str) -> bytes:
    cleaned = text.replace(" ", "").upper()
    cleaned += "=" * (-len(cleaned) % 8)
    return base64.b32decode(cleaned)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="totp-tool")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("code")
    v = sub.add_parser("verify")
    v.add_argument("code")
    n = sub.add_parser("new")
    n.add_argument("account")
    n.add_argument("--issuer", default="totp-tool")
    args = parser.parse_args(argv)
    if args.cmd == "new":
        secret = secrets.token_bytes(20)
        encoded = base64.b32encode(secret).decode()
        uri = ("otpauth://totp/" +
               urllib.parse.quote(
                   f"{args.issuer}:{args.account}") +
               f"?secret={encoded}&issuer=" +
               urllib.parse.quote(args.issuer))
        print("secret:", encoded)
        print("uri:   ", uri)
        print("current code:", totp(secret))
        return 0
    secret = decode_secret(getpass.getpass(
        "Base32 secret (hidden): "))
    if args.cmd == "code":
        remaining = 30 - int(time.time()) % 30
        print(totp(secret),
              f"({remaining}s left)", file=sys.stderr)
        print(totp(secret))
        return 0
    now = time.time()
    ok = any(hmac.compare_digest(
        totp(secret, now + offset), args.code)
        for offset in (-30, 0, 30))
    print("valid" if ok else "INVALID")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
