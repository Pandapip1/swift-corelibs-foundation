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

struct FixtureGenerationFailed: Error {
    let status: Int32
}

enum TLSFixture: String {
    case ca
    case localhost
    case expired
    case mismatch
    case untrusted
    case revocable
    case wildcardLocalhost = "wildcard-localhost"
    case ipAsDNS = "ip-as-dns"
    case commonNameOnly = "common-name-only"
    case commonNameIPOnly = "common-name-ip-only"
    case commonNameBesideSAN = "common-name-beside-san"
    case clientUsage = "client-usage"
    case longestValidity = "longest-validity"
    case validityTooLong = "validity-too-long"
    case longValidityBeforeLimit = "long-validity-before-limit"
    case longValidityFromLimit = "long-validity-from-limit"

    private static let generated = Result(catching: generate)

    private static func generate() throws -> URL {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("ServerTrust-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let generator = Process()
        generator.executableURL = try executableOnPath("sh")
        generator.arguments = [
            try XCTUnwrap(Bundle.module.url(forResource: "ServerTrust", withExtension: nil)).appendingPathComponent("generate.sh").path,
            directory.path,
        ]
        generator.standardOutput = FileHandle.nullDevice
        generator.standardError = FileHandle.nullDevice
        try generator.run()
        generator.waitUntilExit()
        guard generator.terminationStatus == 0 else {
            throw FixtureGenerationFailed(status: generator.terminationStatus)
        }
        return directory
    }

    private static func file(_ name: String) throws -> URL {
        try generated.get().appendingPathComponent(name).appendingPathExtension("pem")
    }

    var url: URL {
        get throws { try TLSFixture.file(rawValue) }
    }

    var certificateDER: Data {
        get throws {
            let pem = try String(contentsOf: url, encoding: .utf8)
            let body = pem.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
            return try XCTUnwrap(Data(base64Encoded: body))
        }
    }

    static var privateKey: URL {
        get throws { try file("key") }
    }
}

enum TLSProtocolVersion: String {
    case tls1_1
    case tls1_2

    var serverArguments: [String] {
        switch self {
        case .tls1_1: ["-\(rawValue)", "-cipher", "DEFAULT@SECLEVEL=0"]
        case .tls1_2: ["-\(rawValue)"]
        }
    }
}

func executableOnPath(_ name: String) throws -> URL {
    let path = ProcessInfo.processInfo.environment["PATH"] ?? ""
    let found = path.split(separator: ":")
        .map { URL(fileURLWithPath: String($0)).appendingPathComponent(name) }
        .first { FileManager.default.isExecutableFile(atPath: $0.path) }
    return try XCTUnwrap(found, "\(name) is not on PATH; the server trust tests need it to run a local TLS server")
}

final class TLSTestServer {
    private let process = Process()
    let port: Int

    init(certificate: TLSFixture, version: TLSProtocolVersion? = nil) throws {
        let output = Pipe()
        process.executableURL = try executableOnPath("openssl")
        process.arguments = [
            "s_server", "-accept", "0", "-www",
            "-cert", try certificate.url.path,
            "-key", try TLSFixture.privateKey.path,
        ] + (version?.serverArguments ?? [])
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try process.run()

        let acceptPrefix = "ACCEPT "
        var received = ""
        var acceptLine: Substring?
        while acceptLine == nil {
            let chunk = output.fileHandleForReading.availableData
            guard !chunk.isEmpty else { break }
            received += String(decoding: chunk, as: UTF8.self)
            acceptLine = received.split(separator: "\n").first { $0.hasPrefix(acceptPrefix) }
        }
        let line = try XCTUnwrap(acceptLine, "openssl s_server exited before accepting connections: \(received)")
        port = try XCTUnwrap(line.split(separator: ":").last.flatMap { Int($0) })
    }

    var url: URL {
        url(host: "localhost")
    }

    func url(host: String) -> URL {
        URL(string: "https://\(host):\(port)/")!
    }

    func stop() {
        process.terminate()
        process.waitUntilExit()
    }
}

let httpOK = 200

#endif
