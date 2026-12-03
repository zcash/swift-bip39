// Copyright Keefer Taylor, 2018
// Copyright Electric Coin Company, 2020

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

import Foundation
import Security

public enum MnemonicLanguageType: Codable, Equatable {
    case english
    case chinese

    public func words() -> [String] {
        switch self {
        case .english:
            return String.englishMnemonics
        case .chinese:
            return String.chineseMnemonics
        }
    }

    /// word → index lookup table for this language's wordlist.
    func wordIndices() -> [String: Int] {
        switch self {
        case .english:
            return Self.englishWordIndices
        case .chinese:
            return Self.chineseWordIndices
        }
    }

    /// UTF-8 word → index lookup table for this language's wordlist.
    ///
    /// Keyed by `ArraySlice<UInt8>` so a word can be looked up straight from a slice of
    /// a caller's phrase buffer, without copying it into a `String` or a new array.
    /// `ArraySlice` equality and hashing depend only on the elements, not on the
    /// slice's indices.
    func utf8WordIndices() -> [ArraySlice<UInt8>: Int] {
        switch self {
        case .english:
            return Self.englishUTF8WordIndices
        case .chinese:
            return Self.chineseUTF8WordIndices
        }
    }

    private static let englishWordIndices: [String: Int] = Dictionary(
        uniqueKeysWithValues: String.englishMnemonics.enumerated().map { ($1, $0) }
    )

    private static let chineseWordIndices: [String: Int] = Dictionary(
        uniqueKeysWithValues: String.chineseMnemonics.enumerated().map { ($1, $0) }
    )

    private static let englishUTF8WordIndices: [ArraySlice<UInt8>: Int] = Dictionary(
        uniqueKeysWithValues: String.englishMnemonics.enumerated().map { (Array($1.utf8)[...], $0) }
    )

    private static let chineseUTF8WordIndices: [ArraySlice<UInt8>: Int] = Dictionary(
        uniqueKeysWithValues: String.chineseMnemonics.enumerated().map { (Array($1.utf8)[...], $0) }
    )
}

public enum MnemonicError: Error {
    case wrongWordCount
    case checksumError
    case invalidWord(word: String)
    case unsupportedLanguage
    case invalidHexstring
    case invalidBitString
    case invalidInput
    case entropyCreationFailed
}

public enum WordCount: Int {
    case twelve = 12
    case fifteen = 15
    case eighteen = 18
    case twentyOne = 21
    case twentFour = 24

    var bitLength: Int {
        self.rawValue / 3 * 32
    }

    var checksumLength: Int {
        self.rawValue / 3
    }
}

public enum Mnemonic {
    /// Entropy lengths BIP-39 allows: 128 to 256 bits, in steps of 32.
    static let bip39EntropyByteCounts: ClosedRange<Int> = 16 ... 32

    /// Entropy lengths the legacy hex and strength-based paths accept: any multiple of
    /// 32 bits, up to the 256 checksum bits a SHA-256 digest can supply.
    static let legacyEntropyByteCounts: ClosedRange<Int> = 4 ... 1_024

    /// Generate a mnemonic from the given hex string in the given language.
    ///
    /// - Parameters:
    ///   - hexString: The hex string to generate a mnemonic from.
    ///   - language: The language to use. Default is english.
    /// - Returns: the mnemonic string or nil if input is invalid
    /// - Throws:
    ///   - `MnemonicError.InvalidHexString`:  when an invalid string is given
    ///   - `MnemonicError.invalidInput` if the entropy is empty, longer than 1024 bytes,
    ///     or its length in bits is not a multiple of 32
    public static func mnemonicString(from hexString: String, language: MnemonicLanguageType = .english) throws -> String {
        guard var seedData = hexString.mnemonicData() else { throw MnemonicError.invalidHexstring }
        var entropy = [UInt8](seedData)
        defer {
            seedData.zeroize()
            entropy.zeroize()
        }

        return try encodeMnemonicString(fromEntropy: entropy, language: language)
    }

    /// Generate a mnemonic from the given entropy bytes in the given language.
    ///
    /// Unlike `mnemonicString(from:language:)` taking a hex string, this overload never
    /// round-trips the entropy through `String` instances, so callers can zero their
    /// entropy buffer after the call.
    ///
    /// - Parameters:
    ///   - entropy: The entropy bytes to encode: 16, 20, 24, 28 or 32 bytes (128 to 256
    ///     bits), the lengths BIP-39 allows.
    ///   - language: The language to use. Default is english.
    /// - Returns: the mnemonic string
    /// - Throws:
    ///   - `MnemonicError.invalidInput` if the entropy length is not one BIP-39 allows
    public static func mnemonicString(from entropy: [UInt8], language: MnemonicLanguageType = .english) throws -> String {
        try requireBIP39EntropyLength(entropy)
        return try encodeMnemonicString(fromEntropy: entropy, language: language)
    }

    /// Generate a mnemonic from the given entropy bytes as UTF-8 bytes in the given language.
    ///
    /// The returned buffer is owned by the caller, who is responsible for zeroing it
    /// (all internal copies are scrubbed before this function returns).
    ///
    /// - Parameters:
    ///   - entropy: The entropy bytes to encode: 16, 20, 24, 28 or 32 bytes (128 to 256
    ///     bits), the lengths BIP-39 allows.
    ///   - language: The language to use. Default is english.
    /// - Returns: the UTF-8 encoded mnemonic phrase, words separated by a single space
    /// - Throws:
    ///   - `MnemonicError.invalidInput` if the entropy length is not one BIP-39 allows
    public static func mnemonicBytes(from entropy: [UInt8], language: MnemonicLanguageType = .english) throws -> [UInt8] {
        try requireBIP39EntropyLength(entropy)

        var indices = try wordIndices(fromEntropy: entropy)
        defer { indices.zeroize() }

        let words = language.words()
        var phrase = [UInt8]()
        phrase.reserveCapacity(indices.count * 9)
        for (position, index) in indices.enumerated() {
            if position > 0 {
                phrase.append(0x20) // " "
            }
            phrase.append(contentsOf: words[index].utf8)
        }
        return phrase
    }

    private static func requireBIP39EntropyLength(_ entropy: [UInt8]) throws {
        guard bip39EntropyByteCounts.contains(entropy.count), entropy.count % 4 == 0 else {
            throw MnemonicError.invalidInput
        }
    }

    /// Encode entropy of any length the legacy paths accept (see `legacyEntropyByteCounts`).
    private static func encodeMnemonicString(fromEntropy entropy: [UInt8], language: MnemonicLanguageType) throws -> String {
        var indices = try wordIndices(fromEntropy: entropy)
        defer { indices.zeroize() }

        let words = language.words()
        return indices.map { words[$0] }.joined(separator: " ")
    }

    /// Encode entropy bytes plus their BIP-39 checksum into wordlist indices.
    ///
    /// The caller is responsible for zeroing the returned array.
    private static func wordIndices(fromEntropy entropy: [UInt8]) throws -> [Int] {
        // bounded above so the checksum never needs more than the 256 bits SHA-256 yields
        guard legacyEntropyByteCounts.contains(entropy.count), entropy.count % 4 == 0 else {
            throw MnemonicError.invalidInput
        }

        let entropyBits = entropy.count * 8
        let checksumBits = entropyBits / 32
        let totalBits = entropyBits + checksumBits
        var hashBytes = SHA256.hash(data: entropy).bytes
        defer { hashBytes.zeroize() }

        var indices = [Int](repeating: 0, count: totalBits / 11)
        for bitIndex in 0 ..< totalBits {
            let bit: Int
            if bitIndex < entropyBits {
                bit = Int((entropy[bitIndex / 8] >> (7 - bitIndex % 8)) & 1)
            } else {
                let checksumBit = bitIndex - entropyBits
                bit = Int((hashBytes[checksumBit / 8] >> (7 - checksumBit % 8)) & 1)
            }
            indices[bitIndex / 11] = (indices[bitIndex / 11] << 1) | bit
        }
        return indices
    }

    /// Generate a deterministic seed string from a Mnemonic String.
    ///
    /// - Parameters:
    ///   - mnemonic: The mnemonic to use.
    ///   - iterations: The iterations to perform in the PBKDF2 algorithm. Default is 2048.
    ///   - passphrase: An optional passphrase. Default is the empty string.
    ///   - language: The language to use. Default is english.
    /// - Returns: hexString representing the deterministic seed bytes
    /// - Throws: `MnemonicError.checksumError` if checksum fails, `MnemonicError.invalidInput` if received input is invalid
    public static func deterministicSeedString(
        from mnemonic: String,
        iterations: Int = 2_048,
        passphrase: String = "",
        language: MnemonicLanguageType = .english
    ) throws -> String {
        try deterministicSeedBytes(from: mnemonic, iterations: iterations, passphrase: passphrase, language: language).hexString
    }

    /// Generate a deterministic seed bytes from a Mnemonic String.
    ///
    /// - Note: The byte buffers this function derives (password, salt, indices,
    ///   entropy, hashes) are scrubbed before it returns, but the `String` copies it
    ///   makes of its `String` inputs (the trimmed phrase, its words, the salt) cannot
    ///   be. Where that matters, hold the phrase as bytes and use
    ///   `deterministicSeedBytes(from: [UInt8], iterations:passphrase:language:)`.
    ///
    /// - Parameters:
    ///   - mnemonic: The mnemonic to use.
    ///   - iterations: The iterations to perform in the PBKDF2 algorithm. Default is 2048.
    ///   - passphrase: An optional passphrase. Default is the empty string.
    ///   - language: The language to use. Default is english.
    /// - Returns: a byte array representing the deterministic seed bytes
    /// - Throws: `MnemonicError.checksumError` if checksum fails, `MnemonicError.invalidInput` if received input is invalid
    public static func deterministicSeedBytes(
        from mnemonic: String,
        iterations: Int = 2_048,
        passphrase: String = "",
        language: MnemonicLanguageType = .english
    ) throws -> [UInt8] {
        let normalizedMnemonic = mnemonic.trimmingCharacters(in: .whitespacesAndNewlines)

        try self.validate(mnemonic: normalizedMnemonic)

        var normalizedData = try self.normalizedString(normalizedMnemonic)
        var saltData = try self.normalizedString("mnemonic" + passphrase)
        var passwordBytes = normalizedData.map { Int8(bitPattern: $0) }
        var saltBytes = [UInt8](saltData)
        defer {
            normalizedData.zeroize()
            saltData.zeroize()
            passwordBytes.zeroize()
            saltBytes.zeroize()
        }

        do {
            let bytes =
            try PKCS5.PBKDF2SHA512(password: passwordBytes, salt: saltBytes, iterations: iterations)
            return bytes
        } catch {
            throw MnemonicError.invalidInput
        }
    }

    /// Generate deterministic seed bytes from a UTF-8 encoded mnemonic phrase.
    ///
    /// Byte-oriented counterpart of `deterministicSeedBytes(from:iterations:passphrase:language:)`
    /// taking a `String`: the phrase never round-trips through `String` instances, so a
    /// caller holding a phrase as scrubbable bytes (e.g. from
    /// `generateMnemonicBytes(wordCount:language:)`) can derive the seed and zero
    /// everything afterwards. All internal copies are scrubbed before this function
    /// returns.
    ///
    /// - Parameters:
    ///   - mnemonic: The UTF-8 encoded mnemonic phrase, words separated by a single space.
    ///     Leading and trailing ASCII whitespace is ignored.
    ///   - iterations: The iterations to perform in the PBKDF2 algorithm. Default is 2048.
    ///   - passphrase: An optional UTF-8 encoded passphrase. Default is empty.
    ///   - language: The language to use. Default is english.
    /// - Returns: a byte array representing the deterministic seed bytes
    /// - Throws: `MnemonicError.checksumError` if checksum fails, `MnemonicError.invalidInput` if received input is invalid
    public static func deterministicSeedBytes(
        from mnemonic: [UInt8],
        iterations: Int = 2_048,
        passphrase: [UInt8] = [],
        language: MnemonicLanguageType = .english
    ) throws -> [UInt8] {
        // trim ASCII whitespace and newlines, as a view into the caller's buffer (no copy)
        let isWhitespace: (UInt8) -> Bool = { $0 == 0x20 || $0 == 0x09 || $0 == 0x0a || $0 == 0x0d }
        let trimmed: ArraySlice<UInt8>
        if let first = mnemonic.firstIndex(where: { !isWhitespace($0) }),
           let last = mnemonic.lastIndex(where: { !isWhitespace($0) }) {
            trimmed = mnemonic[first ... last]
        } else {
            trimmed = []
        }

        // Words are resolved straight from slices of the caller's buffer into a
        // scrubbed index buffer: no `String` or array ever holds the phrase in order.
        try self.validate(mnemonicUTF8: trimmed)

        var passwordBytes = trimmed.map { Int8(bitPattern: $0) }
        let salt = "mnemonic".utf8
        var saltBytes = [UInt8]()
        // reserved up front so appending never reallocates and leaves a stale copy
        saltBytes.reserveCapacity(salt.count + passphrase.count)
        saltBytes.append(contentsOf: salt)
        saltBytes.append(contentsOf: passphrase)
        defer {
            passwordBytes.zeroize()
            saltBytes.zeroize()
        }

        do {
            return try PKCS5.PBKDF2SHA512(password: passwordBytes, salt: saltBytes, iterations: iterations)
        } catch {
            throw MnemonicError.invalidInput
        }
    }

    /// Generate a mnemonic of the given strength and given language.
    ///
    /// - Note: The returned `String` cannot be scrubbed from memory. Prefer
    ///   `generateMnemonic(wordCount:language:)`, and where the phrase itself must be
    ///   scrubbable, `generateMnemonicBytes(wordCount:language:)` or
    ///   `withGeneratedMnemonic(wordCount:language:_:)`.
    ///
    /// - Parameters:
    ///   - strength: The strength to use. This must be a multiple of 32.
    ///   - language: The language to use. Default is english.
    /// - Returns: the random mnemonic phrase of the given strenght and language or `nil` if the strength is invalid or an error occurs
    /// - Throws:
    ///  - `MnemonicError.InvalidInput` if stregth is invalid in the terms of BIP-39
    ///  - `MnemonicError.entropyCreationFailed` if random bytes created for entropy fails
    ///  - `MnemonicError.InvalidHexString`  when an invalid string is given
    ///  - `MnemonicError.invalidBitString` when the resulting bitstring generates an invalid word index
    @available(*, deprecated, message: "Use generateMnemonic(wordCount:language:) instead; it only accepts BIP-39 valid strengths.")
    public static func generateMnemonic(
        strength: Int,
        language: MnemonicLanguageType = .english
    ) throws -> String {
        try generateMnemonic(bitStrength: strength, language: language)
    }

    /// Non-deprecated core of `generateMnemonic(strength:language:)`, kept for the
    /// deprecated public API and `MnemonicInteractor`'s default closures.
    ///
    /// `@usableFromInline` so those public default arguments can reference it without
    /// going through the deprecated API.
    @usableFromInline
    static func generateMnemonic(
        bitStrength: Int,
        language: MnemonicLanguageType = .english
    ) throws -> String {
        guard bitStrength % 32 == 0, legacyEntropyByteCounts.contains(bitStrength / 8) else {
            throw MnemonicError.invalidInput
        }

        var entropy = try secureEntropy(byteCount: bitStrength / 8)
        defer { entropy.zeroize() }

        return try encodeMnemonicString(fromEntropy: entropy, language: language)
    }

    /// Generate a mnemonic phrase of the given word count and language.
    ///
    /// - Note: The returned `String` cannot be scrubbed from memory. Where the phrase
    ///   itself must be scrubbable, use `generateMnemonicBytes(wordCount:language:)` or
    ///   `withGeneratedMnemonic(wordCount:language:_:)` instead.
    ///
    /// - Parameters:
    ///   - wordCount: The number of words the phrase will have, determining its strength.
    ///   - language: The language to use. Default is english.
    /// - Returns: the random mnemonic phrase
    /// - Throws:
    ///  - `MnemonicError.entropyCreationFailed` if random bytes created for entropy fails
    public static func generateMnemonic(
        wordCount: WordCount,
        language: MnemonicLanguageType = .english
    ) throws -> String {
        var entropy = try secureEntropy(byteCount: wordCount.bitLength / 8)
        defer { entropy.zeroize() }

        return try mnemonicString(from: entropy, language: language)
    }

    /// Generate a mnemonic phrase of the given word count and language, as UTF-8 bytes.
    ///
    /// The returned buffer is owned by the caller, who is responsible for zeroing it;
    /// all internal copies of the entropy and the phrase are scrubbed before this
    /// function returns.
    ///
    /// - Parameters:
    ///   - wordCount: The number of words the phrase will have, determining its strength.
    ///   - language: The language to use. Default is english.
    /// - Returns: the UTF-8 encoded random mnemonic phrase, words separated by a single space
    /// - Throws:
    ///  - `MnemonicError.entropyCreationFailed` if random bytes created for entropy fails
    public static func generateMnemonicBytes(
        wordCount: WordCount,
        language: MnemonicLanguageType = .english
    ) throws -> [UInt8] {
        var entropy = try secureEntropy(byteCount: wordCount.bitLength / 8)
        defer { entropy.zeroize() }

        return try mnemonicBytes(from: entropy, language: language)
    }

    /// Generate a mnemonic phrase and pass it to `body` as a raw UTF-8 buffer whose
    /// lifetime is limited to the closure call; the buffer is scrubbed with `memset_s`
    /// before this function returns.
    ///
    /// This is the strongest form of scrubbing this library can offer: the phrase never
    /// escapes into caller-owned storage unless `body` copies it out.
    ///
    /// - Parameters:
    ///   - wordCount: The number of words the phrase will have, determining its strength.
    ///   - language: The language to use. Default is english.
    ///   - body: A closure receiving the UTF-8 encoded phrase, words separated by a single space.
    /// - Returns: the value returned by `body`
    /// - Throws:
    ///  - `MnemonicError.entropyCreationFailed` if random bytes created for entropy fails
    ///  - any error thrown by `body`
    public static func withGeneratedMnemonic<T>(
        wordCount: WordCount,
        language: MnemonicLanguageType = .english,
        _ body: (UnsafeBufferPointer<UInt8>) throws -> T
    ) throws -> T {
        var phrase = try generateMnemonicBytes(wordCount: wordCount, language: language)
        defer { phrase.zeroize() }

        return try phrase.withUnsafeBufferPointer(body)
    }

    /// Fill a fresh buffer with entropy from the system CSPRNG.
    ///
    /// The caller is responsible for zeroing the returned array.
    private static func secureEntropy(byteCount: Int) throws -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: byteCount)

        guard SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes) == errSecSuccess else {
            throw MnemonicError.entropyCreationFailed
        }
        return bytes
    }

    /// Validate that the given string is a valid mnemonic phrase according to BIP-39
    /// - Parameters:
    ///  - mnemonic: a mnemonic phrase string
    /// - Throws:
    ///  - `MnemonicError.wrongWordCount` if the word count is invalid
    ///  - `MnemonicError.invalidWord(word: word)` this phase as a word that's not represented in this library's vocabulary for the detected language.
    ///  - `MnemonicError.unsupportedLanguage` if the given phrase language isn't supported or couldn't be infered
    ///  - `throw MnemonicError.checksumError` if the given phrase has an invalid checksum
    public static func validate(mnemonic: String) throws {
        try validate(mnemonicComponents: mnemonic.components(separatedBy: " "))
    }

    static func validate(mnemonicComponents: [String]) throws {
        guard !mnemonicComponents.isEmpty else {
            throw MnemonicError.wrongWordCount
        }

        guard let wordCount = WordCount(rawValue: mnemonicComponents.count) else {
            throw MnemonicError.wrongWordCount
        }

        // determine the language of the seed or fail
        let language = try determineLanguage(from: mnemonicComponents)
        let vocabulary = language.wordIndices()

        // generate indices array
        var indices = [Int]()
        indices.reserveCapacity(mnemonicComponents.count)
        defer { indices.zeroize() }

        for word in mnemonicComponents {
            guard let indexInVocabulary = vocabulary[word] else {
                throw MnemonicError.invalidWord(word: word)
            }

            indices.append(indexInVocabulary)
        }

        guard checksumIsValid(indices: indices, checksumBits: wordCount.checksumLength) else {
            throw MnemonicError.checksumError
        }
    }

    /// Byte-level counterpart of `validate(mnemonicComponents:)`, with the same checks
    /// in the same order, so it throws the same errors for the same phrase.
    ///
    /// Words are looked up straight from slices of `phrase` (single-space separated, so
    /// consecutive spaces yield an empty, invalid word), and their indices go into a
    /// buffer reserved up front and scrubbed on return. Nothing outside the caller's
    /// buffer ever holds more than one word of the phrase.
    static func validate(mnemonicUTF8 phrase: ArraySlice<UInt8>) throws {
        let separator: UInt8 = 0x20 // " "
        let componentCount = phrase.reduce(1) { $1 == separator ? $0 + 1 : $0 }

        guard let wordCount = WordCount(rawValue: componentCount) else {
            throw MnemonicError.wrongWordCount
        }

        var indices = [Int]()
        // reserved up front so appending never reallocates and leaves a stale copy
        indices.reserveCapacity(componentCount)
        defer { indices.zeroize() }

        var vocabulary: [ArraySlice<UInt8>: Int] = [:]
        var wordStart = phrase.startIndex
        while true {
            let wordEnd = phrase[wordStart...].firstIndex(of: separator) ?? phrase.endIndex
            let word = phrase[wordStart ..< wordEnd]

            if indices.isEmpty {
                // determine the language of the seed from its first word or fail
                if MnemonicLanguageType.english.utf8WordIndices()[word] != nil {
                    vocabulary = MnemonicLanguageType.english.utf8WordIndices()
                } else if MnemonicLanguageType.chinese.utf8WordIndices()[word] != nil {
                    vocabulary = MnemonicLanguageType.chinese.utf8WordIndices()
                } else {
                    throw MnemonicError.unsupportedLanguage
                }
            }

            guard let indexInVocabulary = vocabulary[word] else {
                throw MnemonicError.invalidWord(word: String(decoding: word, as: UTF8.self))
            }
            indices.append(indexInVocabulary)

            guard wordEnd < phrase.endIndex else { break }
            wordStart = phrase.index(after: wordEnd)
        }

        guard checksumIsValid(indices: indices, checksumBits: wordCount.checksumLength) else {
            throw MnemonicError.checksumError
        }
    }

    /// Recompute the SHA256-based checksum encoded in the trailing bits of a phrase's
    /// word indices and compare it against the encoded one.
    private static func checksumIsValid(indices: [Int], checksumBits: Int) -> Bool {
        let totalBits = indices.count * 11
        let entropyBits = totalBits - checksumBits

        var entropy = [UInt8](repeating: 0, count: entropyBits / 8)
        defer { entropy.zeroize() }

        for bitIndex in 0 ..< entropyBits where (indices[bitIndex / 11] >> (10 - bitIndex % 11)) & 1 == 1 {
            entropy[bitIndex / 8] |= 1 << (7 - bitIndex % 8)
        }

        var hashBytes = SHA256.hash(data: entropy).bytes
        defer { hashBytes.zeroize() }

        for checksumBit in 0 ..< checksumBits {
            let bitIndex = entropyBits + checksumBit
            let encoded = (indices[bitIndex / 11] >> (10 - bitIndex % 11)) & 1
            let computed = Int((hashBytes[checksumBit / 8] >> (7 - checksumBit % 8)) & 1)

            guard encoded == computed else {
                return false
            }
        }
        return true
    }

    public static func determineLanguage(from mnemonicWords: [String]) throws -> MnemonicLanguageType {
        guard mnemonicWords.count > 0 else {
            throw MnemonicError.wrongWordCount
        }

        if MnemonicLanguageType.english.wordIndices()[mnemonicWords[0]] != nil {
            return .english
        } else if MnemonicLanguageType.chinese.wordIndices()[mnemonicWords[0]] != nil {
            return .chinese
        } else {
            throw MnemonicError.unsupportedLanguage
        }
    }

    /// Change a string into data.
    /// - Parameter string: the string to convert
    /// - Returns: the utf8 encoded data
    /// - Throws: `MnemonicError.invalidInput` if the given String cannot be converted to Data
    public static func normalizedString(_ string: String) throws -> Data {
        guard let data = string.data(using: .utf8, allowLossyConversion: true),
              let dataString = String(data: data, encoding: .utf8),
              let normalizedData = dataString.data(using: .utf8, allowLossyConversion: false) else {
                  throw MnemonicError.invalidInput
              }
        return normalizedData
    }
}

extension PKCS5 {
    public static func PBKDF2SHA512(password: String, salt: String, iterations: Int = 2_048, keyLength: Int = 64) throws -> [UInt8] {

        let saltData = try Mnemonic.normalizedString(salt)

        return try PBKDF2SHA512(password: password.utf8.map({ Int8(bitPattern: $0) }), salt: [UInt8](saltData), iterations: iterations, keyLength: keyLength)
    }
}

extension Digest {
    var bytes: [UInt8] { Array(makeIterator()) }
    var data: Data { Data(bytes) }
    var hexString: String {
        bytes.hexString
    }
}

extension Array where Element == UInt8 {
    var hexString: String {
        self.map { String(format: "%02x", $0) }.joined()
    }
}
