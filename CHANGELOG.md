# 2.3.0
Key-material hygiene release. No behavior change for valid BIP-39 input.

## Added
- `Mnemonic.generateMnemonic(wordCount:language:)`: word-count based generation that
  makes invalid strengths unrepresentable via the `WordCount` enum.
- Byte-oriented APIs that never round-trip key material through `String`, so callers
  can zero their buffers: `Mnemonic.mnemonicString(from: [UInt8], ...)`,
  `Mnemonic.mnemonicBytes(from:language:)`, `Mnemonic.generateMnemonicBytes(wordCount:language:)`
  and `Mnemonic.deterministicSeedBytes(from: [UInt8], iterations:passphrase:language:)`.
  The entropy overloads accept only the lengths BIP-39 allows (16 to 32 bytes, in steps
  of 4) and throw `MnemonicError.invalidInput` otherwise. The seed overload resolves
  each word straight from the caller's buffer, so no `String` or array ever holds the
  phrase in order.
- `Mnemonic.withGeneratedMnemonic(wordCount:language:_:)`: closure-scoped generation;
  the phrase buffer is scrubbed with `memset_s` when the closure returns.

## Changed
- `generateMnemonic(strength:)` scrubs its entropy buffer after encoding.
- `validate(mnemonic:)` and `deterministicSeedBytes(from:)` now use integer bit
  operations and dictionary word lookups instead of `String` bit arrays, and scrub the
  byte buffers they derive (entropy, word indices, hashes, password and salt). Word
  lookup is also ~2000x faster. The `String` copies these `String`-taking functions
  make of their input (the trimmed phrase, its words, the salt) cannot be scrubbed;
  use the `[UInt8]` overloads where that matters.
- Hex input to `mnemonicString(from:)` whose length is not a multiple of 8 hex digits
  (32 entropy bits) now throws `MnemonicError.invalidInput` instead of producing
  degenerate, non-BIP-39 output.
- Hex input to `mnemonicString(from:)` longer than 1024 bytes of entropy, and
  `generateMnemonic(strength:)` with a strength outside 32...8192 bits, now throw
  `MnemonicError.invalidInput` instead of crashing.

## Deprecated
- `generateMnemonic(strength:language:)` in favor of `generateMnemonic(wordCount:language:)`.
  Strengths below 128 bits produce phrases that `validate(mnemonic:)` itself rejects.
- The `String`-based bit array helpers `UInt8.mnemonicBits()`, `Data.toBitArray()` and
  `[UInt8].toBitArray()`; they are no longer used by the library.

# 2.2.4
- Issue #32 - Update Swift-Crypto to 2.1.0
# 2.2.3
- Issue #29: update swift-crypto to 2.0.5
- Make language enum codable so it can be persisted if needed 
# 2.2.2
- make all variables MnemonicInteractor public 

# 2.2.1 
- make some variables of the MnemonicInteractor public 
# 2.2.0
- MnemonicInteractor. A Class to add better testing abilities and support for a more functional approach

# 2.1.0
- Swift Package Manager Support
- swift-crypto and CryptoKit support


# 2.0.0
- Fixed several bugs. Deprecated 1.0.0

# 1.0.0
** THIS VERSION IS DEPRECATED. DO NOT USE IT ** 
