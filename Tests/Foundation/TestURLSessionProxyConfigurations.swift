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

#if canImport(Glibc)

private let proxiedHost = "target.invalid"

private final class TrustAnyServer: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @Sendable @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        completionHandler(.useCredential, challenge.protectionSpace._serverCertificateChain.map(URLCredential.init(_serverCertificateChain:)))
    }
}

private enum Outcome: Equatable {
    case body(String)
    case error(Int)
}

private func proxy(_ port: Int, allowFailover: Bool = false, excludedDomains: [String] = [], matchDomains: [String] = []) -> _URLSessionProxy {
    var proxy = _URLSessionProxy(httpCONNECTHost: "127.0.0.1", port: port)
    proxy.allowFailover = allowFailover
    proxy.excludedDomains = excludedDomains
    proxy.matchDomains = matchDomains
    return proxy
}

private func load(_ url: URL, through proxies: [_URLSessionProxy]) async -> Outcome {
    let configuration = URLSessionConfiguration.ephemeral
    configuration._proxies = proxies
    let session = URLSession(configuration: configuration, delegate: TrustAnyServer(), delegateQueue: nil)
    defer { session.finishTasksAndInvalidate() }
    do {
        let (data, _) = try await session.data(from: url)
        return .body(String(decoding: data, as: UTF8.self))
    } catch {
        return .error((error as NSError).code)
    }
}

final class TestURLSessionProxyConfigurations: LoopbackServerTest, @unchecked Sendable {
    private let capital = "Kathmandu"

    private func capitalURL(host: String) -> URL {
        URL(string: "http://\(host):\(Self.serverPort)/Nepal")!
    }

    private func connectLine(host: String = proxiedHost, port: Int = LoopbackServerTest.serverPort) -> String {
        "CONNECT \(host):\(port) HTTP/1.1"
    }

    func test_newProxyDefaultsMatchApple() {
        let proxy = _URLSessionProxy(httpCONNECTHost: "127.0.0.1", port: Self.serverPort)
        XCTAssertFalse(proxy.allowFailover)
        XCTAssertEqual(proxy.excludedDomains, [])
        XCTAssertEqual(proxy.matchDomains, [])
        XCTAssertEqual(URLSessionConfiguration.default._proxies, [])
    }

    func test_copiedConfigurationKeepsProxies() {
        let configuration = URLSessionConfiguration.ephemeral
        configuration._proxies = [proxy(Self.serverPort, allowFailover: true, excludedDomains: ["a.test"], matchDomains: ["b.test"])]
        XCTAssertEqual((configuration.copy() as! URLSessionConfiguration)._proxies, configuration._proxies)
    }

    func test_plainHTTPIsTunneledWithConnect() async {
        let tunnel = TestConnectProxy(mode: .tunnel)
        defer { tunnel.stop() }
        let outcome = await load(capitalURL(host: proxiedHost), through: [proxy(tunnel.port)])
        XCTAssertEqual(outcome, .body(capital))
        XCTAssertEqual(tunnel.requests, [connectLine()])
    }

    func test_httpsIsTunneledWithConnect() async throws {
        let server = try TLSTestServer(certificate: .localhost)
        defer { server.stop() }
        let tunnel = TestConnectProxy(mode: .tunnel)
        defer { tunnel.stop() }
        let outcome = await load(server.url(host: proxiedHost), through: [proxy(tunnel.port)])
        guard case .body = outcome else { return XCTFail("\(outcome)") }
        XCTAssertEqual(tunnel.requests, [connectLine(port: server.port)])
    }

    func test_refusingProxyFailsClosed() async {
        let refusing = TestConnectProxy(mode: .refuse)
        defer { refusing.stop() }
        let outcome = await load(capitalURL(host: proxiedHost), through: [proxy(refusing.port)])
        XCTAssertEqual(outcome, .error(NSURLErrorNetworkConnectionLost))
        XCTAssertEqual(refusing.requests, [connectLine()])
    }

    func test_unreachableProxyFailsClosed() async {
        let unreachable = UnreachableProxyPort()
        defer { unreachable.release() }
        let outcome = await load(capitalURL(host: proxiedHost), through: [proxy(unreachable.port)])
        XCTAssertEqual(outcome, .error(NSURLErrorCannotConnectToHost))
    }

    func test_failoverConnectsDirectly() async {
        let refusing = TestConnectProxy(mode: .refuse)
        defer { refusing.stop() }
        let unreachable = UnreachableProxyPort()
        defer { unreachable.release() }
        let afterRefusal = await load(capitalURL(host: proxiedHost), through: [proxy(refusing.port, allowFailover: true)])
        XCTAssertEqual(afterRefusal, .error(NSURLErrorCannotFindHost))
        XCTAssertEqual(refusing.requests, [connectLine()])
        let afterUnreachable = await load(capitalURL(host: proxiedHost), through: [proxy(unreachable.port, allowFailover: true)])
        XCTAssertEqual(afterUnreachable, .error(NSURLErrorCannotFindHost))
    }

    func test_nextProxyIsTriedInOrder() async {
        let refusing = TestConnectProxy(mode: .refuse)
        defer { refusing.stop() }
        let unreachable = UnreachableProxyPort()
        defer { unreachable.release() }
        let tunnel = TestConnectProxy(mode: .tunnel)
        defer { tunnel.stop() }
        let afterRefusal = await load(capitalURL(host: proxiedHost), through: [proxy(refusing.port), proxy(tunnel.port)])
        XCTAssertEqual(afterRefusal, .body(capital))
        XCTAssertEqual(refusing.requests, [connectLine()])
        let afterUnreachable = await load(capitalURL(host: proxiedHost), through: [proxy(unreachable.port), proxy(tunnel.port)])
        XCTAssertEqual(afterUnreachable, .body(capital))
        XCTAssertEqual(tunnel.requests, [connectLine(), connectLine()])
    }

    func test_loopbackHostsBypassProxies() async {
        let tunnel = TestConnectProxy(mode: .tunnel)
        defer { tunnel.stop() }
        for host in ["localhost", "localhost.", "127.0.0.1"] {
            let outcome = await load(capitalURL(host: host), through: [proxy(tunnel.port)])
            XCTAssertEqual(outcome, .body(capital), host)
        }
        XCTAssertEqual(tunnel.requests, [])
    }

    func test_excludedDomainsMatchWholeLabels() async {
        for excluded in [[proxiedHost], ["invalid"], ["*.invalid"], [".invalid"]] {
            let tunnel = TestConnectProxy(mode: .tunnel)
            defer { tunnel.stop() }
            let outcome = await load(capitalURL(host: proxiedHost), through: [proxy(tunnel.port, excludedDomains: excluded)])
            XCTAssertEqual(outcome, .error(NSURLErrorCannotFindHost), "\(excluded)")
            XCTAssertEqual(tunnel.requests, [], "\(excluded)")
        }
        let tunnel = TestConnectProxy(mode: .tunnel)
        defer { tunnel.stop() }
        let partialLabel = await load(capitalURL(host: proxiedHost), through: [proxy(tunnel.port, excludedDomains: ["arget.invalid"])])
        XCTAssertEqual(partialLabel, .body(capital))
        XCTAssertEqual(tunnel.requests, [connectLine()])
    }

    func test_matchDomainsLimitAProxy() async {
        let narrow = TestConnectProxy(mode: .tunnel)
        defer { narrow.stop() }
        let catchAll = TestConnectProxy(mode: .tunnel)
        defer { catchAll.stop() }
        let unmatched = await load(capitalURL(host: proxiedHost), through: [proxy(narrow.port, matchDomains: ["other.test"])])
        XCTAssertEqual(unmatched, .error(NSURLErrorCannotFindHost))
        let fallsThrough = await load(capitalURL(host: proxiedHost), through: [proxy(narrow.port, matchDomains: ["other.test"]), proxy(catchAll.port)])
        XCTAssertEqual(fallsThrough, .body(capital))
        XCTAssertEqual(narrow.requests, [])
        XCTAssertEqual(catchAll.requests, [connectLine()])
    }
}

#endif
