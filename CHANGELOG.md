## Unreleased

- BREAKING: `stream_encrypt_in_place`, `block_encrypt_in_place`,
  `stream_decrypt_in_place` and `block_decrypt_in_place` take associated data
  (`SharedInfo2` in SEC 1). Pass `&[]` to keep the previous behaviour; ciphertexts
  made without associated data are unchanged [#38]
- Add `Suite::shared_info1`, fed into the KDF as the HKDF salt. Existing suites
  return `None` [#38]

[#38]: https://github.com/LFDT-Lockness/generic-ecies/pull/38

## v0.3.0

- BREAKING: mark all errors as non-exhaustive. Future additional errors will not be a breaking change [#36]
- BREAKING: bump generic-ec version [#36]
- Properly zeroize all secrets derived during KEM [#36]

[#36]: https://github.com/LFDT-Lockness/generic-ecies/pull/?

## v0.2.0

- Fixed panic in `EncryptedMessage::from_bytes` when given zero-length or too-short input

## v0.1.0

Initial release
