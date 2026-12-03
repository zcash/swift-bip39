// Copyright Electric Coin Company, 2026

import Foundation

extension Array where Element: FixedWidthInteger {
    /// Overwrite the array's storage with zeros.
    ///
    /// Uses `memset_s`, which is guaranteed by C11 (K.3.7.4.1) not to be
    /// optimized away, unlike a plain loop or `memset`.
    mutating func zeroize() {
        withUnsafeMutableBytes { buffer in
            guard let baseAddress = buffer.baseAddress else { return }
            _ = memset_s(baseAddress, buffer.count, 0, buffer.count)
        }
    }
}

extension Data {
    /// Overwrite the data's storage with zeros. See `Array.zeroize()`.
    mutating func zeroize() {
        withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
            guard let baseAddress = buffer.baseAddress else { return }
            _ = memset_s(baseAddress, buffer.count, 0, buffer.count)
        }
    }
}
