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

    private static let englishWordIndices: [String: Int] = Dictionary(
        uniqueKeysWithValues: String.englishMnemonics.enumerated().map { ($1, $0) }
    )

    private static let chineseWordIndices: [String: Int] = Dictionary(
        uniqueKeysWithValues: String.chineseMnemonics.enumerated().map { ($1, $0) }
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
    /// Generate a mnemonic from the given hex string in the given language.
    ///
    /// - Parameters:
    ///   - hexString: The hex string to generate a mnemonic from.
    ///   - language: The language to use. Default is english.
    /// - Returns: the mnemonic string or nil if input is invalid
    /// - Throws:
    ///   - `MnemonicError.InvalidHexString`:  when an invalid string is given
    ///   - `MnemonicError.invalidBitString` when the resulting bitstring generates an invalid word index
    public static func mnemonicString(from hexString: String, language: MnemonicLanguageType = .english) throws -> String {
        guard let seedData = hexString.mnemonicData() else { throw MnemonicError.invalidHexstring }
        return try mnemonicString(from: [UInt8](seedData), language: language)
    }

    /// Generate a mnemonic from the given entropy bytes in the given language.
    ///
    /// Unlike `mnemonicString(from:language:)` taking a hex string, this overload never
    /// round-trips the entropy through `String` instances, so callers can zero their
    /// entropy buffer after the call.
    ///
    /// - Parameters:
    ///   - entropy: The entropy bytes to encode. The length in bits must be a multiple of 32.
    ///   - language: The language to use. Default is english.
    /// - Returns: the mnemonic string
    /// - Throws:
    ///   - `MnemonicError.invalidInput` if the entropy length is not a multiple of 32 bits
    public static func mnemonicString(from entropy: [UInt8], language: MnemonicLanguageType = .english) throws -> String {
        var indices = try wordIndices(fromEntropy: entropy)
        defer { indices.zeroize() }

        let words = language.words()
        return indices.map { words[$0] }.joined(separator: " ")
    }

    /// Generate a mnemonic from the given entropy bytes as UTF-8 bytes in the given language.
    ///
    /// The returned buffer is owned by the caller, who is responsible for zeroing it
    /// (all internal copies are scrubbed before this function returns).
    ///
    /// - Parameters:
    ///   - entropy: The entropy bytes to encode. The length in bits must be a multiple of 32.
    ///   - language: The language to use. Default is english.
    /// - Returns: the UTF-8 encoded mnemonic phrase, words separated by a single space
    /// - Throws:
    ///   - `MnemonicError.invalidInput` if the entropy length is not a multiple of 32 bits
    public static func mnemonicBytes(from entropy: [UInt8], language: MnemonicLanguageType = .english) throws -> [UInt8] {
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

    /// Encode entropy bytes plus their BIP-39 checksum into wordlist indices.
    ///
    /// The caller is responsible for zeroing the returned array.
    private static func wordIndices(fromEntropy entropy: [UInt8]) throws -> [Int] {
        guard !entropy.isEmpty, entropy.count % 4 == 0 else {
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
        // trim ASCII whitespace and newlines
        let isWhitespace: (UInt8) -> Bool = { $0 == 0x20 || $0 == 0x09 || $0 == 0x0a || $0 == 0x0d }
        var trimmed = [UInt8](mnemonic.drop(while: isWhitespace).reversed().drop(while: isWhitespace).reversed())
        defer { trimmed.zeroize() }

        // The components are transient single-word `String`s from the public wordlists;
        // the secret — their order — stays in scrubbable buffers only.
        let components = trimmed
            .split(separator: 0x20, omittingEmptySubsequences: false)
            .map { String(decoding: $0, as: UTF8.self) }

        try self.validate(mnemonicComponents: components)

        var passwordBytes = trimmed.map { Int8(bitPattern: $0) }
        var saltBytes = [UInt8]("mnemonic".utf8) + passphrase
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
    static func generateMnemonic(
        bitStrength: Int,
        language: MnemonicLanguageType = .english
    ) throws -> String {
        guard bitStrength % 32 == 0 else {
            throw MnemonicError.invalidInput
        }

        var entropy = try secureEntropy(byteCount: bitStrength / 8)
        defer { entropy.zeroize() }

        return try mnemonicString(from: entropy, language: language)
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
