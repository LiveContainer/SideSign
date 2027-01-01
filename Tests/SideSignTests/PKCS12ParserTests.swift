//
//  PKCS12ParserTests.swift
//  SideSignTests
//

import Foundation
import Testing
@testable import SideSign
import CodeSignKit

@Suite("PKCS12Parser safety and MAC verification")
struct PKCS12ParserTests {

    @Test
    func parseSafeTLVRejectsOverflowingAndOutOfBoundsLengths() {
        // Exact crash vector: 8-byte long-form length with MSB set -> negative Int
        let negativeLength = Data([0x30, 0x88, 0x80, 0, 0, 0, 0, 0, 0, 0])
        // 8-byte Int.max length -> current + length arithmetic overflow
        let overflowingEnd = Data([0x30, 0x88, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        // 9-byte length -> left-shift overflow
        let nineByteLength = Data([0x30, 0x89, 0x01, 0, 0, 0, 0, 0, 0, 0, 0])
        // Truncated & indefinite lengths
        let truncatedLong = Data([0x30, 0x82, 0x01])
        let indefinite = Data([0x30, 0x80])
        let truncatedShort = Data([0x30, 0x05, 0x01, 0x02])

        #expect(SideSign.PKCS12Parser.parseSafeTLV(from: negativeLength) == nil)
        #expect(SideSign.PKCS12Parser.parseSafeTLV(from: overflowingEnd) == nil)
        #expect(SideSign.PKCS12Parser.parseSafeTLV(from: nineByteLength) == nil)
        #expect(SideSign.PKCS12Parser.parseSafeTLV(from: truncatedLong) == nil)
        #expect(SideSign.PKCS12Parser.parseSafeTLV(from: indefinite) == nil)
        #expect(SideSign.PKCS12Parser.parseSafeTLV(from: truncatedShort) == nil)
        #expect(SideSign.PKCS12Parser.parseSafeTLV(from: Data([0x30, 0x00]), at: -1) == nil)

        // Data.isPKCS12 must not crash on overflowing DER or non-zero-startIndex slices
        #expect(!negativeLength.isPKCS12)
        #expect(!overflowingEnd.isPKCS12)
        #expect(!nineByteLength.isPKCS12)
        let prefixed = Data([0xFF, 0x30, 0x00])
        #expect(prefixed.dropFirst().isPKCS12)
    }

    @Test
    func extractRejectsMalformedOuterDERWithoutCrashing() {
        let payloads: [Data] = [
            Data(),
            Data([0x30, 0x88, 0x80, 0, 0, 0, 0, 0, 0, 0]),
            Data([0x30, 0x88, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
            Data([0x30, 0x89, 0x01, 0, 0, 0, 0, 0, 0, 0, 0]),
            Data([0x04, 0x02, 0x00, 0x00]),
        ]
        for payload in payloads {
            #expect(throws: CertificateError.self) {
                _ = try SideSign.PKCS12Parser.extract(payload, password: "test")
            }
        }
    }

    @Test
    func unencryptedPKCS12BuilderRoundtripWithoutMAC() throws {
        // Generate self-signed cert + RSA key via openssl if available, or test empty/unencrypted flow
        let fixtures = try generateTestCertAndKey()
        defer { try? FileManager.default.removeItem(at: fixtures.dir) }

        let p12 = try SideSign.PKCS12Parser.createUnencrypted(cert: fixtures.certDER, key: fixtures.keyDER)
        #expect(p12.isPKCS12)

        let extracted = try SideSign.PKCS12Parser.extractUnencrypted(p12)
        #expect(extracted.cert == fixtures.certDER)
        #expect(!extracted.key.isEmpty)
    }

    @Test
    func encryptedPKCS12WithSHA256AndSHA1MACRejectsWrongPasswordsSafely() throws {
        let fixtures = try generateTestCertAndKey()
        defer { try? FileManager.default.removeItem(at: fixtures.dir) }

        let rightPassword = "MACHINE-ID-TEST-1234"

        for macAlg in ["sha256", "sha1", "sha384", "sha512"] {
            let p12URL = fixtures.dir.appendingPathComponent("test_\(macAlg).p12")
            try runOpenSSL([
                "pkcs12", "-export",
                "-out", p12URL.path,
                "-inkey", fixtures.keyPEMURL.path,
                "-in", fixtures.certPEMURL.path,
                "-passout", "pass:\(rightPassword)",
                "-certpbe", "AES-256-CBC",
                "-keypbe", "AES-256-CBC",
                "-macalg", macAlg,
                "-iter", "10",
            ])
            let p12Data = try Data(contentsOf: p12URL)

            // Right password succeeds
            let extracted = try SideSign.PKCS12Parser.extract(p12Data, password: rightPassword)
            #expect(extracted.cert == fixtures.certDER)
            #expect(!extracted.key.isEmpty)

            // Wrong password throws cleanly (never traps even across 600 wrong passwords,
            // which previously hit false-positive PKCS#7 padding + ASN1Helper.parseTLV trap)
            for i in 0..<600 {
                #expect(throws: CertificateError.self) {
                    _ = try SideSign.PKCS12Parser.extract(p12Data, password: "WRONG_\(i)")
                }
            }

            // Empty / nil password also rejected cleanly
            #expect(throws: CertificateError.self) {
                _ = try SideSign.PKCS12Parser.extract(p12Data, password: nil)
            }
        }
    }

    @Test
    func encryptedPKCS12WithEmptyPasswordSucceeds() throws {
        let fixtures = try generateTestCertAndKey()
        defer { try? FileManager.default.removeItem(at: fixtures.dir) }

        let p12URL = fixtures.dir.appendingPathComponent("empty_pwd.p12")
        try runOpenSSL([
            "pkcs12", "-export",
            "-out", p12URL.path,
            "-inkey", fixtures.keyPEMURL.path,
            "-in", fixtures.certPEMURL.path,
            "-passout", "pass:",
            "-certpbe", "AES-256-CBC",
            "-keypbe", "AES-256-CBC",
            "-macalg", "sha256",
            "-iter", "10",
        ])
        let p12Data = try Data(contentsOf: p12URL)

        let extractedNil = try SideSign.PKCS12Parser.extract(p12Data, password: nil)
        #expect(extractedNil.cert == fixtures.certDER)

        let extractedEmpty = try SideSign.PKCS12Parser.extract(p12Data, password: "")
        #expect(extractedEmpty.cert == fixtures.certDER)

        // Sliced Data (non-zero startIndex) must also work cleanly
        let sliced = (Data([0xAA, 0xBB]) + p12Data).dropFirst(2)
        let extractedSlice = try SideSign.PKCS12Parser.extract(sliced, password: "")
        #expect(extractedSlice.cert == fixtures.certDER)

        #expect(throws: CertificateError.self) {
            _ = try SideSign.PKCS12Parser.extract(p12Data, password: "non-empty-wrong")
        }
    }

    @Test
    func legacyPBES1PKCS12RejectsWrongPasswordAndExtractsWithRightPassword() throws {
        let fixtures = try generateTestCertAndKey()
        defer { try? FileManager.default.removeItem(at: fixtures.dir) }

        let p12URL = fixtures.dir.appendingPathComponent("legacy_pbes1.p12")
        // OpenSSL -legacy uses RC2-40-CBC / 3DES-CBC + SHA-1 MAC; skip gracefully if provider unavailable
        guard (try? runOpenSSL([
            "pkcs12", "-export",
            "-out", p12URL.path,
            "-inkey", fixtures.keyPEMURL.path,
            "-in", fixtures.certPEMURL.path,
            "-passout", "pass:LEGACY-SECRET",
            "-legacy",
            "-iter", "10",
        ])) != nil else {
            return
        }

        let p12Data = try Data(contentsOf: p12URL)
        let extracted = try SideSign.PKCS12Parser.extract(p12Data, password: "LEGACY-SECRET")
        #expect(extracted.cert == fixtures.certDER)
        #expect(!extracted.key.isEmpty)

        #expect(throws: CertificateError.self) {
            _ = try SideSign.PKCS12Parser.extract(p12Data, password: "WRONG-LEGACY-SECRET")
        }
    }

    // MARK: - Helpers

    private struct TestFixtures {
        let dir: URL
        let keyPEMURL: URL
        let certPEMURL: URL
        let keyDER: Data
        let certDER: Data
    }

    private func generateTestCertAndKey() throws -> TestFixtures {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("SideSignP12Tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let keyPEM = dir.appendingPathComponent("key.pem")
        let certPEM = dir.appendingPathComponent("cert.pem")
        let keyDERURL = dir.appendingPathComponent("key.der")
        let certDERURL = dir.appendingPathComponent("cert.der")

        try runOpenSSL([
            "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", keyPEM.path, "-out", certPEM.path,
            "-days", "1", "-nodes", "-subj", "/CN=SideSignTest",
        ])
        try runOpenSSL(["x509", "-in", certPEM.path, "-outform", "DER", "-out", certDERURL.path])
        try runOpenSSL(["pkcs8", "-topk8", "-nocrypt", "-in", keyPEM.path, "-outform", "DER", "-out", keyDERURL.path])

        return TestFixtures(
            dir: dir,
            keyPEMURL: keyPEM,
            certPEMURL: certPEM,
            keyDER: try Data(contentsOf: keyDERURL),
            certDER: try Data(contentsOf: certDERURL)
        )
    }

    private func runOpenSSL(_ arguments: [String]) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = ["openssl"] + arguments
        process.standardOutput = Pipe()
        process.standardError = Pipe()
        try process.run()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw CertificateError.invalidData(cause: "openssl exited with status \(process.terminationStatus)")
        }
    }
}
