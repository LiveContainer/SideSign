//
//  PKCS12Parser.swift
//  SideSign
//
//  Created by Magesh K on 30/08/26.
//  Copyright © 2026 SideSign. All rights reserved.
//

import Foundation
import Crypto
import CodeSignKit

public enum PKCS12Parser {
    public static func extract(_ data: Data, password: String?) throws -> (cert: Data, key: Data) {
        let normalizedData = data.startIndex == 0 ? data : Data(data)
        let resolvedPassword = password ?? ""
        try validateStructureAndMAC(normalizedData, password: resolvedPassword)
        do {
            let parser = try CodeSignKit.PKCS12Parser(p12Data: normalizedData, password: resolvedPassword)
            guard let certDER = parser.leafCertificate?.rawDER else {
                throw CertificateError.pkcs12ImportFailed(cause: "No X.509 certificate in PKCS#12 archive")
            }
            return (certDER, parser.privateKeyDER ?? Data())
        } catch let error as CertificateError {
            throw error
        } catch {
            throw CertificateError.pkcs12ImportFailed(cause: error.localizedDescription)
        }
    }

    public static func create(cert: Data, key: Data?, password: String?) throws -> Data {
        guard let certDER = CertificateParser.extractDER(cert) else {
            throw CertificateError.invalidData(cause: "Invalid certificate data")
        }
        let keyDER = key.flatMap { CertificateParser.extractDER($0, boundaryKeyword: "PRIVATE KEY") } ?? key
        do {
            return try PKCS12Builder.build(certificateDER: certDER, privateKeyDER: keyDER, password: password)
        } catch {
            throw CertificateError.pkcs12ExportFailed(cause: error.localizedDescription)
        }
    }

    public static func extractUnencrypted(_ data: Data) throws -> (cert: Data, key: Data) {
        try extract(data, password: nil)
    }

    public static func createUnencrypted(cert: Data, key: Data?) throws -> Data {
        try create(cert: cert, key: key, password: nil)
    }

    // MARK: - Safe ASN.1 DER Pre-Validation & RFC 7292 MAC Verification

    private static let oidDataDER: [UInt8]   = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01]
    private static let oidSHA1DER: [UInt8]   = [0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A]
    private static let oidSHA256DER: [UInt8] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]
    private static let oidSHA384DER: [UInt8] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]
    private static let oidSHA512DER: [UInt8] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]
    private static let maxMACIterations = 10_000_000

    private struct SafeTLV {
        let tag: UInt8
        let value: Data
        let rawDER: Data
        let totalLength: Int
    }

    /// Overflow- and slice-safe ASN.1 DER TLV parser used to validate PKCS#12 archives
    /// before invoking CodeSignKit (whose `ASN1Helper.parseTLV` traps on overflowing
    /// long-form lengths or invalid ranges when handed malformed/wrongly decrypted bytes).
    internal static func parseSafeTLV(from data: Data, at offset: Int = 0) -> (tag: UInt8, value: Data, totalLength: Int)? {
        guard let tlv = readSafeTLV(from: data, at: offset) else { return nil }
        return (tlv.tag, tlv.value, tlv.totalLength)
    }

    private static func readSafeTLV(from data: Data, at offset: Int = 0) -> SafeTLV? {
        guard offset >= 0, offset < data.count else { return nil }
        let base = data.startIndex
        let tag = data[base + offset]
        var current = offset + 1
        guard current < data.count else { return nil }

        let firstLen = data[base + current]
        current += 1

        let length: Int
        if (firstLen & 0x80) == 0 {
            length = Int(firstLen)
        } else {
            let numBytes = Int(firstLen & 0x7F)
            guard numBytes > 0, numBytes <= data.count - current else { return nil }
            var len = 0
            for i in 0..<numBytes {
                guard len <= Int.max >> 8 else { return nil }
                len = (len << 8) | Int(data[base + current + i])
            }
            current += numBytes
            length = len
        }

        guard length >= 0, length <= data.count - current else { return nil }
        let valueStart = base + current
        let valueEnd = valueStart + length
        let total = current + length - offset
        let rawStart = base + offset
        let rawEnd = rawStart + total
        return SafeTLV(
            tag: tag,
            value: Data(data[valueStart..<valueEnd]),
            rawDER: Data(data[rawStart..<rawEnd]),
            totalLength: total
        )
    }

    private static func readSafeSequenceChildren(from content: Data) -> [SafeTLV]? {
        var items: [SafeTLV] = []
        var offset = 0
        while offset < content.count {
            guard let tlv = readSafeTLV(from: content, at: offset) else { return nil }
            items.append(tlv)
            offset += tlv.totalLength
        }
        return items
    }

    private static func parsePositiveInt(from data: Data) -> Int? {
        guard !data.isEmpty else { return nil }
        // Reject negative two's complement ASN.1 INTEGER values
        if (data[data.startIndex] & 0x80) != 0 { return nil }
        var value = 0
        for byte in data {
            guard value <= Int.max >> 8 else { return nil }
            value = (value << 8) | Int(byte)
        }
        return value
    }

    /// Validates the outer PKCS#12 PFX ASN.1 structure and, when RFC 7292 `MacData` is
    /// present with a supported HMAC digest algorithm, verifies the password MAC before
    /// attempting bag decryption. This deterministically rejects wrong passwords instead
    /// of letting false-positive PKCS#7 padding pass random bytes to DER parsing.
    internal static func validateStructureAndMAC(_ data: Data, password: String) throws {
        guard let pfxTLV = readSafeTLV(from: data), pfxTLV.tag == 0x30 else {
            throw CertificateError.pkcs12ImportFailed(cause: "Invalid PKCS#12 structure (not an ASN.1 SEQUENCE)")
        }
        guard let pfxChildren = readSafeSequenceChildren(from: pfxTLV.value), pfxChildren.count >= 2 else {
            throw CertificateError.pkcs12ImportFailed(cause: "Truncated PKCS#12 PFX structure")
        }

        let authSafeTLV = pfxChildren[1]
        guard authSafeTLV.tag == 0x30,
              let authSafeChildren = readSafeSequenceChildren(from: authSafeTLV.value),
              authSafeChildren.count >= 2
        else {
            throw CertificateError.pkcs12ImportFailed(cause: "Invalid authSafe ContentInfo")
        }

        let contentType = [UInt8](authSafeChildren[0].rawDER)
        guard let contentWrappedTLV = readSafeTLV(from: authSafeChildren[1].value) else {
            throw CertificateError.pkcs12ImportFailed(cause: "Missing content in authSafe")
        }

        // Verify RFC 7292 MacData when present and authSafe carries pkcs7-data (OCTET STRING)
        guard pfxChildren.count >= 3,
              pfxChildren[2].tag == 0x30,
              contentType == oidDataDER,
              contentWrappedTLV.tag == 0x04
        else {
            return
        }

        guard let macChildren = readSafeSequenceChildren(from: pfxChildren[2].value),
              macChildren.count >= 2,
              macChildren[0].tag == 0x30,
              macChildren[1].tag == 0x04
        else {
            throw CertificateError.pkcs12ImportFailed(cause: "Malformed PKCS#12 MacData")
        }

        guard let digestInfoChildren = readSafeSequenceChildren(from: macChildren[0].value),
              digestInfoChildren.count >= 2,
              digestInfoChildren[0].tag == 0x30,
              digestInfoChildren[1].tag == 0x04,
              let algChildren = readSafeSequenceChildren(from: digestInfoChildren[0].value),
              !algChildren.isEmpty
        else {
            throw CertificateError.pkcs12ImportFailed(cause: "Malformed PKCS#12 DigestInfo")
        }

        let digestOID = [UInt8](algChildren[0].rawDER)
        let expectedDigest = digestInfoChildren[1].value
        let macSalt = macChildren[1].value

        let iterations: Int
        if macChildren.count >= 3 && macChildren[2].tag == 0x02 {
            guard let parsed = parsePositiveInt(from: macChildren[2].value),
                  parsed >= 1,
                  parsed <= maxMACIterations
            else {
                throw CertificateError.pkcs12ImportFailed(cause: "Invalid PKCS#12 MAC iteration count")
            }
            iterations = parsed
        } else {
            iterations = 1
        }

        let authSafeBytes = contentWrappedTLV.value
        let matched: Bool
        switch digestOID {
        case oidSHA1DER:
            matched = verifyPKCS12MAC(
                hash: Insecure.SHA1.self, blockSize: 64, digestSize: 20,
                password: password, salt: macSalt, iterations: iterations,
                authSafeBytes: authSafeBytes, expectedDigest: expectedDigest
            )
        case oidSHA256DER:
            matched = verifyPKCS12MAC(
                hash: SHA256.self, blockSize: 64, digestSize: 32,
                password: password, salt: macSalt, iterations: iterations,
                authSafeBytes: authSafeBytes, expectedDigest: expectedDigest
            )
        case oidSHA384DER:
            matched = verifyPKCS12MAC(
                hash: SHA384.self, blockSize: 128, digestSize: 48,
                password: password, salt: macSalt, iterations: iterations,
                authSafeBytes: authSafeBytes, expectedDigest: expectedDigest
            )
        case oidSHA512DER:
            matched = verifyPKCS12MAC(
                hash: SHA512.self, blockSize: 128, digestSize: 64,
                password: password, salt: macSalt, iterations: iterations,
                authSafeBytes: authSafeBytes, expectedDigest: expectedDigest
            )
        default:
            // Unknown MAC OID (e.g., PBMAC1): allow parser to handle without false rejection
            return
        }

        guard matched else {
            throw CertificateError.pkcs12ImportFailed(cause: "Invalid PKCS#12 password (MAC verification failed)")
        }
    }

    private static func verifyPKCS12MAC<H: HashFunction>(
        hash: H.Type,
        blockSize v: Int,
        digestSize u: Int,
        password: String,
        salt: Data,
        iterations: Int,
        authSafeBytes: Data,
        expectedDigest: Data
    ) -> Bool {
        // RFC 7292 Appendix B.1 encodes password as UTF-16BE + 2-byte NUL terminator
        var utf16Password = Data()
        utf16Password.reserveCapacity(password.utf16.count * 2 + 2)
        for unit in password.utf16 {
            utf16Password.append(UInt8((unit >> 8) & 0xFF))
            utf16Password.append(UInt8(unit & 0xFF))
        }
        utf16Password.append(0x00)
        utf16Password.append(0x00)

        if checkSingleMAC(
            hash: hash, blockSize: v, digestSize: u,
            passwordBytes: utf16Password, salt: salt, iterations: iterations,
            authSafeBytes: authSafeBytes, expectedDigest: expectedDigest
        ) {
            return true
        }

        // Some producers (e.g. OpenSSL with an explicit NULL password) use a zero-length
        // password byte sequence instead of [0x00, 0x00] when password is empty.
        if password.isEmpty {
            return checkSingleMAC(
                hash: hash, blockSize: v, digestSize: u,
                passwordBytes: Data(), salt: salt, iterations: iterations,
                authSafeBytes: authSafeBytes, expectedDigest: expectedDigest
            )
        }

        return false
    }

    private static func checkSingleMAC<H: HashFunction>(
        hash: H.Type,
        blockSize v: Int,
        digestSize u: Int,
        passwordBytes: Data,
        salt: Data,
        iterations: Int,
        authSafeBytes: Data,
        expectedDigest: Data
    ) -> Bool {
        guard expectedDigest.count == u else { return false }

        // RFC 7292 Appendix B.2 with ID = 3 (MAC key) and key length n = u (so c = 1)
        let d = Data(repeating: 0x03, count: v)
        let sPrime = repeatToBlockMultiple(salt, blockSize: v)
        let pPrime = repeatToBlockMultiple(passwordBytes, blockSize: v)

        var input = Data()
        input.reserveCapacity(d.count + sPrime.count + pPrime.count)
        input.append(d)
        input.append(sPrime)
        input.append(pPrime)

        var a = Data(H.hash(data: input))
        if iterations > 1 {
            for _ in 2...iterations {
                a = Data(H.hash(data: a))
            }
        }

        let key = SymmetricKey(data: a)
        return HMAC<H>.isValidAuthenticationCode(expectedDigest, authenticating: authSafeBytes, using: key)
    }

    private static func repeatToBlockMultiple(_ bytes: Data, blockSize v: Int) -> Data {
        guard !bytes.isEmpty else { return Data() }
        let targetLen = v * ((bytes.count + v - 1) / v)
        var out = Data()
        out.reserveCapacity(targetLen)
        while out.count < targetLen {
            let remaining = targetLen - out.count
            if remaining >= bytes.count {
                out.append(bytes)
            } else {
                out.append(bytes.prefix(remaining))
            }
        }
        return out
    }
}
