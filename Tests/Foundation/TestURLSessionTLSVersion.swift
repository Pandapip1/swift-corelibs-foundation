// This source file is part of the Swift.org open source project
//
// Copyright (c) 2026 Apple Inc. and the Swift project authors
// Licensed under Apache License v2.0 with Runtime Library Exception
//
// See https://swift.org/LICENSE.txt for license information
// See https://swift.org/CONTRIBUTORS.txt for the list of Swift project authors
//

#if NS_FOUNDATION_ALLOWS_TESTABLE_IMPORT
    #if canImport(SwiftFoundationNetworking) && !DEPLOYMENT_RUNTIME_OBJC
        @testable import SwiftFoundationNetworking
    #else
        @testable import FoundationNetworking
    #endif
#endif

#if !os(Windows)

final class TestURLSessionTLSVersion: XCTestCase {
    private func fetchInHelper(version: TLSProtocolVersion) throws -> String {
        let server = try TLSTestServer(certificate: .localhost, version: version)
        defer { server.stop() }

        let permissiveConfiguration = FileManager.default.temporaryDirectory
            .appendingPathComponent("TestURLSessionTLSVersion-\(UUID().uuidString).cnf")
        try """
            openssl_conf = defaults
            [defaults]
            ssl_conf = ssl
            [ssl]
            system_default = permissive
            [permissive]
            MinProtocol = TLSv1
            CipherString = DEFAULT@SECLEVEL=0

            """.write(to: permissiveConfiguration, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: permissiveConfiguration) }

        let helper = Process()
        let output = Pipe()
        helper.executableURL = try xdgTestHelperURL()
        helper.arguments = ["--fetch", server.url.absoluteString]
        var environment = ProcessInfo.processInfo.environment
        environment["OPENSSL_CONF"] = permissiveConfiguration.path
        environment["SSL_CERT_FILE"] = try TLSFixture.ca.url.path
        helper.environment = environment
        helper.standardOutput = output
        try helper.run()
        let printed = output.fileHandleForReading.readDataToEndOfFile()
        helper.waitUntilExit()
        XCTAssertEqual(helper.terminationStatus, 0)
        return String(decoding: printed, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    func test_serverOfferingOnlyTLS1_1IsRejected() throws {
        XCTAssertEqual(try fetchInHelper(version: .tls1_1), "error \(NSURLErrorSecureConnectionFailed)")
    }

    func test_serverOfferingTLS1_2IsAccepted() throws {
        XCTAssertEqual(try fetchInHelper(version: .tls1_2), "status \(httpOK)")
    }
}

#endif
