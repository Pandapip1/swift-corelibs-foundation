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

private typealias Answer = @Sendable (URLAuthenticationChallenge) -> (URLSession.AuthChallengeDisposition, URLCredential?)

private final class ChallengeLog: @unchecked Sendable {
    private let lock = NSLock()
    private var received: [(level: String, challenge: URLAuthenticationChallenge)] = []

    func record(_ level: String, _ challenge: URLAuthenticationChallenge) {
        lock.withLock { received.append((level, challenge)) }
    }

    var challenges: [URLAuthenticationChallenge] { lock.withLock { received.map(\.challenge) } }
    var levels: [String] { lock.withLock { received.map(\.level) } }
}

private final class ServerTrustDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    let log = ChallengeLog()
    private let answer: Answer

    init(answer: @escaping Answer) {
        self.answer = answer
    }

    var challenges: [URLAuthenticationChallenge] { log.challenges }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @Sendable @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        log.record("task", challenge)
        let (disposition, credential) = answer(challenge)
        completionHandler(disposition, credential)
    }
}

private final class SessionLevelDelegate: NSObject, URLSessionDelegate, @unchecked Sendable {
    let log = ChallengeLog()
    private let answer: Answer

    init(answer: @escaping Answer) {
        self.answer = answer
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @Sendable @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        log.record("session", challenge)
        let (disposition, credential) = answer(challenge)
        completionHandler(disposition, credential)
    }
}

private final class BothLevelsDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    let log = ChallengeLog()
    private let answer: Answer

    init(answer: @escaping Answer) {
        self.answer = answer
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @Sendable @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        log.record("session", challenge)
        let (disposition, credential) = answer(challenge)
        completionHandler(disposition, credential)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @Sendable @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        log.record("task", challenge)
        let (disposition, credential) = answer(challenge)
        completionHandler(disposition, credential)
    }
}

private let trustPresented: Answer = { challenge in
    (.useCredential, URLCredential(_serverCertificateChain: challenge.protectionSpace._serverCertificateChain!))
}

private enum FetchResult: Equatable {
    case status(Int)
    case error(Int)
}

private func fetch(_ url: URL, delegate: URLSessionDelegate?) async -> FetchResult {
    let session = URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)
    defer { session.finishTasksAndInvalidate() }
    do {
        let (_, response) = try await session.data(from: url)
        return .status((response as! HTTPURLResponse).statusCode)
    } catch {
        return .error((error as NSError).code)
    }
}

final class TestURLSessionServerTrust: XCTestCase {
    private var previousCertificateFile: String?

    override func setUpWithError() throws {
        previousCertificateFile = ProcessInfo.processInfo.environment["SSL_CERT_FILE"]
        setenv("SSL_CERT_FILE", try TLSFixture.ca.url.path, 1)
    }

    override func tearDown() {
        if let previousCertificateFile {
            setenv("SSL_CERT_FILE", previousCertificateFile, 1)
        } else {
            unsetenv("SSL_CERT_FILE")
        }
    }

    private func run(_ certificate: TLSFixture, host: String = "localhost", delegate: URLSessionDelegate?) async throws -> FetchResult {
        let server = try TLSTestServer(certificate: certificate)
        defer { server.stop() }
        return await fetch(server.url(host: host), delegate: delegate)
    }

    func test_challengeIsRaisedForHTTPSWithServerTrustProtectionSpace() async throws {
        let delegate = ServerTrustDelegate { _ in (.performDefaultHandling, nil) }
        let server = try TLSTestServer(certificate: .localhost)
        defer { server.stop() }

        let result = await fetch(server.url, delegate: delegate)

        XCTAssertEqual(result, .status(httpOK))
        let challenge = try XCTUnwrap(delegate.challenges.first)
        XCTAssertEqual(delegate.challenges.count, 1)
        let space = challenge.protectionSpace
        XCTAssertEqual(space.authenticationMethod, NSURLAuthenticationMethodServerTrust)
        XCTAssertEqual(space.host, "localhost")
        XCTAssertEqual(space.port, server.port)
        XCTAssertEqual(space.protocol, "https")
        XCTAssertNil(space.realm)
        XCTAssertEqual(challenge.previousFailureCount, 0)
        XCTAssertNil(challenge.proposedCredential)
        XCTAssertEqual(space._serverCertificateChain, [try TLSFixture.localhost.certificateDER])
        XCTAssertNil(space._serverTrustFailure)
    }

    func test_defaultHandlingRejectsExpiredCertificate() async throws {
        let delegate = ServerTrustDelegate { _ in (.performDefaultHandling, nil) }
        let result = try await run(.expired, delegate: delegate)
        XCTAssertEqual(result, .error(NSURLErrorServerCertificateHasBadDate))
        XCTAssertEqual(delegate.challenges.first?.protectionSpace._serverTrustFailure, .expired)
    }

    func test_defaultHandlingRejectsUnknownIssuer() async throws {
        let delegate = ServerTrustDelegate { _ in (.performDefaultHandling, nil) }
        let result = try await run(.untrusted, delegate: delegate)
        XCTAssertEqual(result, .error(NSURLErrorServerCertificateUntrusted))
        XCTAssertEqual(delegate.challenges.first?.protectionSpace._serverTrustFailure, .unknownIssuer)
    }

    func test_defaultHandlingRejectsHostnameMismatch() async throws {
        let delegate = ServerTrustDelegate { _ in (.performDefaultHandling, nil) }
        let result = try await run(.mismatch, delegate: delegate)
        XCTAssertEqual(result, .error(NSURLErrorServerCertificateUntrusted))
        XCTAssertEqual(delegate.challenges.first?.protectionSpace._serverTrustFailure, .hostnameMismatch)
    }

    func test_hostMatchingFollowsSubjectAlternativeNamesOnly() async throws {
        let cases: [(TLSFixture, String, FetchResult)] = [
            (.localhost, "127.0.0.1", .status(httpOK)),
            (.localhost, "LOCALHOST", .status(httpOK)),
            (.ipAsDNS, "127.0.0.1", .error(NSURLErrorServerCertificateUntrusted)),
            (.commonNameOnly, "localhost", .error(NSURLErrorServerCertificateUntrusted)),
            (.commonNameIPOnly, "127.0.0.1", .error(NSURLErrorServerCertificateUntrusted)),
            (.commonNameBesideSAN, "localhost", .error(NSURLErrorServerCertificateUntrusted)),
            (.wildcardLocalhost, "localhost", .error(NSURLErrorServerCertificateUntrusted)),
        ]
        for (certificate, host, expected) in cases {
            let result = try await run(certificate, host: host, delegate: ServerTrustDelegate { _ in (.performDefaultHandling, nil) })
            XCTAssertEqual(result, expected, "\(certificate.rawValue) at \(host)")
        }
    }

    func test_failureReasonNamesWhatFailed() async throws {
        let cases: [(TLSFixture, String, _ServerTrustFailure?, FetchResult)] = [
            (.localhost, "localhost", nil, .status(httpOK)),
            (.expired, "localhost", .expired, .error(NSURLErrorServerCertificateHasBadDate)),
            (.untrusted, "localhost", .unknownIssuer, .error(NSURLErrorServerCertificateUntrusted)),
            (.mismatch, "localhost", .hostnameMismatch, .error(NSURLErrorServerCertificateUntrusted)),
            (.ipAsDNS, "127.0.0.1", .hostnameMismatch, .error(NSURLErrorServerCertificateUntrusted)),
            (.clientUsage, "localhost", .wrongUsage, .error(NSURLErrorServerCertificateUntrusted)),
            (.validityTooLong, "localhost", .validityPeriodTooLong, .error(NSURLErrorServerCertificateUntrusted)),
        ]
        for (certificate, host, failure, expected) in cases {
            let delegate = ServerTrustDelegate { _ in (.performDefaultHandling, nil) }
            let result = try await run(certificate, host: host, delegate: delegate)
            XCTAssertEqual(result, expected, "\(certificate.rawValue) at \(host)")
            XCTAssertEqual(delegate.challenges.first?.protectionSpace._serverTrustFailure, failure, "\(certificate.rawValue) at \(host)")
        }
    }

    func test_leafValidityPeriodIsLimitedAsOnApple() async throws {
        let cases: [(TLSFixture, FetchResult, _ServerTrustFailure?)] = [
            (.longestValidity, .status(httpOK), nil),
            (.validityTooLong, .error(NSURLErrorServerCertificateUntrusted), .validityPeriodTooLong),
            (.longValidityBeforeLimit, .status(httpOK), nil),
            (.longValidityFromLimit, .error(NSURLErrorServerCertificateUntrusted), .validityPeriodTooLong),
        ]
        for (certificate, expected, failure) in cases {
            let delegate = ServerTrustDelegate { _ in (.performDefaultHandling, nil) }
            let result = try await run(certificate, delegate: delegate)
            XCTAssertEqual(result, expected, certificate.rawValue)
            XCTAssertEqual(delegate.challenges.first?.protectionSpace._serverTrustFailure, failure, certificate.rawValue)
        }
    }

    func test_rejectProtectionSpaceFallsBackToDefaultHandling() async throws {
        let accepted = try await run(.localhost, delegate: ServerTrustDelegate { _ in (.rejectProtectionSpace, nil) })
        XCTAssertEqual(accepted, .status(httpOK))

        let rejecting = ServerTrustDelegate { _ in (.rejectProtectionSpace, nil) }
        let rejected = try await run(.untrusted, delegate: rejecting)
        XCTAssertEqual(rejected, .error(NSURLErrorServerCertificateUntrusted))
        XCTAssertEqual(rejecting.challenges.count, 1)
    }

    func test_withoutDelegateDefaultHandlingApplies() async throws {
        let accepted = try await run(.localhost, delegate: nil)
        XCTAssertEqual(accepted, .status(httpOK))

        let rejected = try await run(.expired, delegate: nil)
        XCTAssertEqual(rejected, .error(NSURLErrorServerCertificateHasBadDate))
    }

    func test_cancelAuthenticationChallengeFailsWithCancelled() async throws {
        let delegate = ServerTrustDelegate { _ in (.cancelAuthenticationChallenge, nil) }
        let result = try await run(.localhost, delegate: delegate)
        XCTAssertEqual(result, .error(NSURLErrorCancelled))
        XCTAssertEqual(delegate.challenges.count, 1)
    }

    func test_useCredentialWithoutCredentialIsDefaultHandling() async throws {
        let accepted = try await run(.localhost, delegate: ServerTrustDelegate { _ in (.useCredential, nil) })
        XCTAssertEqual(accepted, .status(httpOK))

        let rejected = try await run(.untrusted, delegate: ServerTrustDelegate { _ in (.useCredential, nil) })
        XCTAssertEqual(rejected, .error(NSURLErrorServerCertificateUntrusted))
    }

    func test_useCredentialForPresentedTrustOverridesEvaluation() async throws {
        let result = try await run(.untrusted, delegate: ServerTrustDelegate(answer: trustPresented))
        XCTAssertEqual(result, .status(httpOK))
    }

    func test_useCredentialWithAnyCredentialTrustsTheServer() async throws {
        let other = try TLSFixture.localhost.certificateDER
        let credentials = [
            URLCredential(_serverCertificateChain: [other]),
            URLCredential(user: "user", password: "password", persistence: .none),
            URLCredential(user: "user", password: "password", persistence: .forSession),
            URLCredential(user: "user", password: "password", persistence: .permanent),
        ]
        for credential in credentials {
            let result = try await run(.untrusted, delegate: ServerTrustDelegate { _ in (.useCredential, credential) })
            XCTAssertEqual(result, .status(httpOK), "\(credential)")
        }
    }

    func test_serverTrustCredentialIsForSessionWithoutPassword() throws {
        let credential = URLCredential(_serverCertificateChain: [try TLSFixture.localhost.certificateDER])
        XCTAssertEqual(credential.persistence, .forSession)
        XCTAssertNil(credential.user)
        XCTAssertNil(credential.password)
        XCTAssertFalse(credential.hasPassword)
    }

    func test_sessionLevelDelegateAloneGetsTheChallenge() async throws {
        let delegate = SessionLevelDelegate(answer: trustPresented)
        let result = try await run(.untrusted, delegate: delegate)
        XCTAssertEqual(result, .status(httpOK))
        XCTAssertEqual(delegate.log.levels, ["session"])
    }

    func test_taskLevelDelegateAloneGetsTheChallenge() async throws {
        let delegate = ServerTrustDelegate(answer: trustPresented)
        let result = try await run(.untrusted, delegate: delegate)
        XCTAssertEqual(result, .status(httpOK))
        XCTAssertEqual(delegate.log.levels, ["task"])
    }

    func test_sessionLevelDelegateTakesPrecedenceOverTaskLevel() async throws {
        let trusting = BothLevelsDelegate(answer: trustPresented)
        let trusted = try await run(.untrusted, delegate: trusting)
        XCTAssertEqual(trusted, .status(httpOK))
        XCTAssertEqual(trusting.log.levels, ["session"])

        let defaulting = BothLevelsDelegate { _ in (.performDefaultHandling, nil) }
        let rejected = try await run(.untrusted, delegate: defaulting)
        XCTAssertEqual(rejected, .error(NSURLErrorServerCertificateUntrusted))
        XCTAssertEqual(defaulting.log.levels, ["session"])
    }

    func test_revocationIsNotRequired() async throws {
        let delegate = ServerTrustDelegate { _ in (.performDefaultHandling, nil) }
        let result = try await run(.revocable, delegate: delegate)
        XCTAssertEqual(result, .status(httpOK))
        XCTAssertNil(delegate.challenges.first?.protectionSpace._serverTrustFailure)
    }
}

#endif
