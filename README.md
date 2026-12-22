# Dual-Mode Hardware Authenticator

A dual-mode authentication project combining TOTP and FIDO2 hardware authentication, with a planned nRF52840-based implementation.

## Project Overview

The project aims to develop a hardware authenticator supporting two authentication mechanisms:

1. TOTP (RFC 6238): Time-based one-time password generation using HMAC cryptography.
2. FIDO2: Hardware-backed authentication using WebAuthn and CTAP2 standards.

## Current Implementation

The initial software implementation focuses on TOTP.

### Features

- TOTP generation based on RFC 6238.
- Base32 encoding and decoding.
- otpauth:// URI handling.
- OpenSSL 3 HMAC integration.
- SHA-1, SHA-256 and SHA-512 support.
- Command-line interface.
- Automated test suite.

## Technology Stack

- C (C99)
- OpenSSL 3
- Make
- Git

## Testing

The TOTP implementation has passed 57 RFC-related test cases in the development environment.

## Build Instructions

Install OpenSSL 3:

    brew install openssl@3

Build:

    make

Run tests:

    make test

Clean:

    make clean

## Project Roadmap

- [x] TOTP implementation
- [x] Base32 encoding and decoding
- [x] OpenSSL HMAC integration
- [x] otpauth URI handling
- [x] RFC test suite
- [ ] FIDO2 implementation
- [ ] CTAP2 integration
- [ ] nRF52840 hardware integration
- [ ] Hardware prototype testing

## Hardware Platform

The planned hardware platform is the Nordic Semiconductor nRF52840.

## Security Notice

This is an ongoing development project and is not yet production-ready.

Do not commit real authentication secrets or private credentials.

## License

MIT License
