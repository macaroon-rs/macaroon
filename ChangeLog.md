# macaroon Change Log

## Version 0.4.0 - UNRELEASED (macaroon)

- Document verification semantics: satisfiers allow caveats rather than require them, and a macaroon without a caveat passes a verifier that would accept it. Add tests that pin this behaviour down.
- Remove `ByteString` from the public API (#81). Methods that took a `ByteString` (`Macaroon::create`, `add_first_party_caveat`, `add_third_party_caveat`, `Verifier::satisfy_exact`) now take `impl AsRef<[u8]>`, so pass `&str`, `String`, `&[u8]` or `Vec<u8>` directly and drop the `.into()`. Accessors (`Macaroon::identifier`, and `predicate`, `id` and `verifier_id` on caveats) return `&[u8]`. `VerifyFunc` is now `fn(&[u8]) -> bool`.
- `Macaroon::caveats` returns `&[Caveat]`, and `first_party_caveats` and `third_party_caveats` return `Vec<&Caveat>`, instead of cloning
- Replace `sodiumoxide` (libsodium) with pure-Rust RustCrypto crates: `hmac` and `sha2` for HMAC-SHA256, and `crypto_secretbox` for XSalsa20-Poly1305. Signatures and third-party caveat encryption are unchanged and stay compatible with libmacaroons, pymacaroons and 0.3 tokens. The crate now builds for `wasm32-wasip1`.
- Compare `MacaroonKey` values, and so macaroon signatures during verification, in constant time using `subtle`
- Deprecate `initialize()`, which now does nothing. `MacaroonError::InitializationError` is no longer returned.
- Remove `impl From<sodiumoxide::crypto::auth::hmacsha256::Key> for MacaroonKey`
- Update `base64` to 0.23. `MacaroonError` implements `From<base64::DecodeError>`, so this changes the public API. Decoding still accepts tokens with or without padding.
- Remove unused `env_logger` dev-dependency
- Raise minimum required Rust version to v1.85
- Replace the archived `actions-rs` CI actions; add fmt, docs, beta, MSRV and `cargo-llvm-cov` coverage jobs

## Version 0.3.0 - Oct 13, 2022 (macaroon)

This is a backwards-incompatible release with respect to serialized macaroon signatures, because the HMAC has changed. This version should have signatures interoperable with `libmacaroon-rs v0.1.x`, and with most popular Macaroon implementations in other languages.

- Revert HMAC back to SHA-256 (breaks signatures)
- Dependency updates
- Update Rust edition to 2021, and minimum required Rust version to v1.56
- Public API "flattened" (internal modules no longer exposed), and some internal cryptographic functions removed from API
- Fix several trivial panics deserializing tokens
- Flexible decoding of base64-encoded macaroons (either URL-safe base64 or "standard" base64)
- Refactor MacaroonError, MacaroonKey, and Macaroon::deserialize()

## Version 0.2.0 - Sep 24, 2021 (macaroon)

First release of [`macaroon`](https://crates.io/crates/macaroon) crate from the new [`macaroon-rs`](https://github.com/macaroon-rs) github organization.

Macaroon signatures created with this version are not compatible with prior releases, because of the HMAC change.

- Several refactors to code and API
- Dependencies updated
- Macaroon HMAC changed from SHA-256 to SHA-512-256

## Version 0.1.1 - Feb 22, 2017 (libmacaroon-rs)

- Coverage using [coveralls.io](https://coveralls.io/github/jacklund/libmacaroon-rs?branch=trunk)
- Expanded coverage of unit tests
- Bug fix for version 1 deserialization

## Version 0.1.0 - Feb 20, 2017 (libmacaroon-rs)

Initial commit. Functionality:

- Macaroons with first- and third-party caveats
- Serialization/Deserialization using [libmacaroons](https://github.com/rescrv/libmacaroons) version 1, 2, and 2J (JSON) formats
- Verification of first-party caveats using either exact string comparison or submitted verification function
- Verification of third-party caveats using discharge macaroons
