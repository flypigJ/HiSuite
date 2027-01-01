# Third-Party Notices for CleanShare

## Clean-Room Origin Statement

`CleanShare` (`src/CleanShare/` and `src/CleanShare.Tests/`) is an original Clean-Room implementation written from scratch solely from the neutral wire-protocol specification in `docs/clean-room/share-protocol-spec.md` and publicly available standards:

- **NIST FIPS 197 / SP 800-38A**: Advanced Encryption Standard (AES) block cipher modes (CBC, CFB, CTR).
- **IETF RFC 2104**: HMAC Keyed-Hashing for Message Authentication (`HMAC-SHA256`).
- **IETF RFC 5869**: HMAC-based Extract-and-Expand Key Derivation Function (`HKDF-SHA256`).
- **IETF RFC 7042**: Locally Administered IEEE 802 MAC test identifiers (`02:00:00:00:00:01`) used exclusively in synthetic loopback tests.
- **Bluetooth SIG Assigned Numbers**: Standard 16-bit/128-bit UUID representation (`0000XXXX-0000-1000-8000-00805F9B34FB`).

## Runtime Dependencies

**Zero third-party libraries or packages are included, linked, or redistributed.**

`CleanShare` targets `.NET 10` (`net10.0`) and relies exclusively on the standard Microsoft `.NET` Base Class Library (`System.*` namespaces provided by the `.NET` runtime).
