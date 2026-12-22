import Foundation
import Network

setvbuf(stdout, nil, _IOLBF, 0)
let directory = URL(fileURLWithPath: CommandLine.arguments[1])
let fixtures = URL(fileURLWithPath: CommandLine.arguments[2])
let requestTimeout: TimeInterval = 15

final class Child {
    let process = Process()
    let port: Int
    init(_ executable: String, _ arguments: [String], readyLine: @escaping (String) -> Int?) {
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = [executable] + arguments
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try! process.run()
        var received = ""
        var found: Int?
        while found == nil {
            let chunk = output.fileHandleForReading.availableData
            precondition(!chunk.isEmpty, "\(executable) exited: \(received)")
            received += String(decoding: chunk, as: UTF8.self)
            found = received.split(separator: "\n").lazy.compactMap { readyLine(String($0)) }.first
        }
        port = found!
    }
    deinit { process.terminate(); process.waitUntilExit() }
}

final class Proxy {
    let child: Child
    let log: URL
    init(mode: String) {
        log = FileManager.default.temporaryDirectory.appendingPathComponent("proxy-\(UUID().uuidString).log")
        FileManager.default.createFile(atPath: log.path, contents: nil)
        child = Child("python3", [directory.appendingPathComponent("proxy.py").path, mode, log.path]) { Int($0) }
    }
    var port: Int { child.port }
    var requests: [String] { (try? String(contentsOf: log, encoding: .utf8))?.split(separator: "\n").map(String.init) ?? [] }
}

func deadPort() -> Int {
    let probe = socket(AF_INET, SOCK_STREAM, 0)
    var address = sockaddr_in()
    address.sin_family = sa_family_t(AF_INET)
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { _ = bind(probe, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
    withUnsafeMutablePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { _ = getsockname(probe, $0, &length) } }
    close(probe)
    return Int(UInt16(bigEndian: address.sin_port))
}

func httpServer() -> Child {
    Child("python3", [directory.appendingPathComponent("http_server.py").path]) { Int($0) }
}

func tlsServer() -> Child {
    Child("openssl", ["s_server", "-accept", "0", "-www", "-cert", fixtures.appendingPathComponent("localhost.pem").path,
                      "-key", fixtures.appendingPathComponent("key.pem").path]) { line in
        line.hasPrefix("ACCEPT") ? Int(line.split(separator: ":").last!) : nil
    }
}

final class TrustAnything: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if let trust = challenge.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }
}

func connectProxy(_ port: Int, failover: Bool? = nil, excluded: [String]? = nil, match: [String]? = nil) -> ProxyConfiguration {
    var configuration = ProxyConfiguration(httpCONNECTProxy: .hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: UInt16(port))!), tlsOptions: nil)
    if let failover { configuration.allowFailover = failover }
    if let excluded { configuration.excludedDomains = excluded }
    if let match { configuration.matchDomains = match }
    return configuration
}

func load(_ url: URL, _ proxies: [ProxyConfiguration], dictionary: [AnyHashable: Any]? = nil) async -> String {
    let configuration = URLSessionConfiguration.ephemeral
    configuration.timeoutIntervalForRequest = requestTimeout
    configuration.proxyConfigurations = proxies
    if let dictionary { configuration.connectionProxyDictionary = dictionary }
    let session = URLSession(configuration: configuration, delegate: TrustAnything(), delegateQueue: nil)
    defer { session.invalidateAndCancel() }
    do {
        let (_, response) = try await session.data(from: url)
        return "status \((response as! HTTPURLResponse).statusCode)"
    } catch {
        return "error \((error as NSError).code)"
    }
}

func report(_ outcome: String, _ proxies: [Proxy]) -> String {
    "\(outcome) proxied=\(proxies.map(\.requests))"
}

var cases: [String: () async -> String] = [:]
cases["default allowFailover"] = { "\(connectProxy(deadPort()).allowFailover) excludedDomains=\(connectProxy(deadPort()).excludedDomains) matchDomains=\(connectProxy(deadPort()).matchDomains)" }
for host in ["target.invalid", "localhost", "127.0.0.1"] {
    cases["tunnel https \(host)"] = {
        let tls = tlsServer(); let proxy = Proxy(mode: "tunnel")
        return report(await load(URL(string: "https://\(host):\(tls.port)/")!, [connectProxy(proxy.port, failover: false)]), [proxy])
    }
    cases["tunnel http \(host)"] = {
        let http = httpServer(); let proxy = Proxy(mode: "tunnel")
        return report(await load(URL(string: "http://\(host):\(http.port)/")!, [connectProxy(proxy.port, failover: false)]), [proxy])
    }
}
for failover in [false, true] {
    cases["refusing proxy failover=\(failover)"] = {
        let http = httpServer(); let proxy = Proxy(mode: "refuse")
        return report(await load(URL(string: "http://target.invalid:\(http.port)/")!, [connectProxy(proxy.port, failover: failover)]), [proxy])
    }
    cases["dead proxy failover=\(failover)"] = {
        let http = httpServer()
        return await load(URL(string: "http://target.invalid:\(http.port)/")!, [connectProxy(deadPort(), failover: failover)])
    }
    cases["refusing then live failover=\(failover)"] = {
        let http = httpServer(); let refusing = Proxy(mode: "refuse"); let live = Proxy(mode: "tunnel")
        return report(await load(URL(string: "http://target.invalid:\(http.port)/")!,
                                 [connectProxy(refusing.port, failover: failover), connectProxy(live.port, failover: failover)]), [refusing, live])
    }
    cases["dead then live failover=\(failover)"] = {
        let http = httpServer(); let live = Proxy(mode: "tunnel")
        return report(await load(URL(string: "http://target.invalid:\(http.port)/")!,
                                 [connectProxy(deadPort(), failover: failover), connectProxy(live.port, failover: failover)]), [live])
    }
}
for excluded in [["127.0.0.1"], ["0.0.1"], ["localhost"]] {
    cases["excluded \(excluded) at 127.0.0.1"] = {
        let http = httpServer(); let proxy = Proxy(mode: "tunnel")
        return report(await load(URL(string: "http://127.0.0.1:\(http.port)/")!, [connectProxy(proxy.port, failover: false, excluded: excluded)]), [proxy])
    }
}
for excluded in [["target.invalid"], ["invalid"], ["*.invalid"], [".invalid"], ["arget.invalid"]] {
    cases["excluded \(excluded) at target.invalid"] = {
        let http = httpServer(); let proxy = Proxy(mode: "tunnel")
        return report(await load(URL(string: "http://target.invalid:\(http.port)/")!, [connectProxy(proxy.port, failover: false, excluded: excluded)]), [proxy])
    }
}
cases["match [other.test] at target.invalid"] = {
    let http = httpServer(); let proxy = Proxy(mode: "tunnel")
    return report(await load(URL(string: "http://target.invalid:\(http.port)/")!, [connectProxy(proxy.port, failover: false, match: ["other.test"])]), [proxy])
}
cases["match [other.test] then catch-all"] = {
    let http = httpServer(); let first = Proxy(mode: "tunnel"); let second = Proxy(mode: "tunnel")
    return report(await load(URL(string: "http://target.invalid:\(http.port)/")!,
                             [connectProxy(first.port, failover: false, match: ["other.test"]), connectProxy(second.port, failover: false)]), [first, second])
}
cases["dictionary and proxyConfigurations"] = {
    let http = httpServer(); let configured = Proxy(mode: "tunnel"); let dictionaryProxy = Proxy(mode: "tunnel")
    let dictionary: [AnyHashable: Any] = [
        "HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": dictionaryProxy.port,
        "HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": dictionaryProxy.port,
    ]
    return report(await load(URL(string: "http://target.invalid:\(http.port)/")!, [connectProxy(configured.port, failover: false)], dictionary: dictionary),
                  [configured, dictionaryProxy])
}
for host in ["target.local", "localhost.", "127.0.0.2", "[::1]", "target.localhost"] {
    cases["loopback bypass http \(host)"] = {
        let http = httpServer(); let proxy = Proxy(mode: "tunnel")
        return report(await load(URL(string: "http://\(host):\(http.port)/")!, [connectProxy(proxy.port, failover: false)]), [proxy])
    }
}
cases["two requests one session"] = {
    let http = httpServer(); let proxy = Proxy(mode: "tunnel")
    let configuration = URLSessionConfiguration.ephemeral
    configuration.proxyConfigurations = [connectProxy(proxy.port, failover: false)]
    let session = URLSession(configuration: configuration)
    defer { session.invalidateAndCancel() }
    let url = URL(string: "http://target.invalid:\(http.port)/")!
    _ = try? await session.data(from: url)
    _ = try? await session.data(from: url)
    return report("done", [proxy])
}

if CommandLine.arguments.count > 3 {
    let name = CommandLine.arguments[3]
    print("\(name): \(await cases[name]!())")
} else {
    for name in cases.keys.sorted() { print(name) }
}
