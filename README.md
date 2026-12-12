# TOTP Tool

RFC 6238 time-based one-time passwords: generate codes, verify with a one-step drift window, and provision new secrets with otpauth URIs.

Standard library only. Offline. No dependencies.

## Install

```bash
pip install git+https://github.com/deyman12/totp-tool.git
```

## Usage

```bash
totp-tool new alice@example.com --issuer MyApp
totp-tool code
totp-tool verify 123456
```

## Notes

- SHA1 is the interoperable default authenticator apps expect; the HMAC construction makes it safe here despite SHA1's collision weakness.

## License

MIT
