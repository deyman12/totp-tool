import sys
sys.path.insert(0, "src")
from totp_tool.cli import hotp, totp

SECRET = b"12345678901234567890"


def test_rfc_vectors():
    # RFC 4226 Appendix D
    assert hotp(SECRET, 0) == "755224"
    assert hotp(SECRET, 1) == "287082"
    # RFC 6238 Appendix B (SHA1, 8 digits, t=59)
    assert totp(SECRET, at=59, digits=8) == "94287082"


if __name__ == "__main__":
    import traceback
    failed = 0
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            try:
                _fn()
                print(f"PASS {_name}")
            except Exception:
                failed += 1
                traceback.print_exc()
    raise SystemExit(1 if failed else 0)
