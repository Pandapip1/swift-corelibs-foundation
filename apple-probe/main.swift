import Foundation
import Security

setvbuf(stdout, nil, _IOLBF, 0)
let requestTimeout: TimeInterval = 15
let fixtures = URL(fileURLWithPath: CommandLine.arguments[1])
let verifyDate = ISO8601DateFormatter().date(from: "2027-01-01T00:00:00Z")!

func pem(_ name: String) -> Data {
    let text = try! String(contentsOf: fixtures.appendingPathComponent("\(name).pem"), encoding: .utf8)
    let body = text.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
    return Data(base64Encoded: body)!
}

func certificate(_ name: String) -> SecCertificate {
    SecCertificateCreateWithData(nil, pem(name) as CFData)!
}

func evaluate(_ leaf: String, host: String, at date: Date = verifyDate) -> String {
    var trust: SecTrust?
    SecTrustCreateWithCertificates([certificate(leaf)] as CFArray, SecPolicyCreateSSL(true, host as CFString), &trust)
    SecTrustSetAnchorCertificates(trust!, [certificate("ca")] as CFArray)
    SecTrustSetAnchorCertificatesOnly(trust!, true)
    SecTrustSetVerifyDate(trust!, date as CFDate)
    var error: CFError?
    let trusted = SecTrustEvaluateWithError(trust!, &error)
    return trusted ? "trusted" : "rejected \(error.map { CFErrorGetCode($0) } ?? 0)"
}

if CommandLine.arguments.count == 3 && CommandLine.arguments[2] == "validity" {
    let directory = fixtures
    func validityCertificate(_ name: String) -> SecCertificate {
        let text = try! String(contentsOf: directory.appendingPathComponent("\(name).pem"), encoding: .utf8)
        let body = text.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        return SecCertificateCreateWithData(nil, Data(base64Encoded: body)! as CFData)!
    }
    let anchor = validityCertificate("ca")
    let oneDay: TimeInterval = 86_400
    for leaf in ["days398", "days399", "days825", "days825plus1s", "days825plus1h", "days825plus3601s", "days825plus2h", "days825plus3h", "days825plus4h", "days825plus6h", "days825plus8h", "days825plus10h", "days825plus11h", "days825plus43199s", "days825plus12h", "days825plus86399s", "days826", "days826plus1s", "days3000", "days826issued20190630", "days826issued20190630T000001", "days826issued20190630T120000", "days826issued20190630T225959", "days826issued20190630T230000", "days826issued20190630T230001", "days826issued20190630T235959", "days826issued20190701", "days825via3000dayintermediate", "clientusage"] {
        let certificate = validityCertificate(leaf)
        let notBefore = SecCertificateCopyNotValidBeforeDate(certificate)! as Date
        var trust: SecTrust?
        let chain = leaf.hasSuffix("intermediate") ? [certificate, validityCertificate("intermediate")] : [certificate]
        SecTrustCreateWithCertificates(chain as CFArray, SecPolicyCreateSSL(true, "localhost" as CFString), &trust)
        SecTrustSetAnchorCertificates(trust!, [anchor] as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust!, true)
        SecTrustSetVerifyDate(trust!, notBefore.addingTimeInterval(oneDay) as CFDate)
        var error: CFError?
        let trusted = SecTrustEvaluateWithError(trust!, &error)
        print("validity \(leaf): \(trusted ? "trusted" : "rejected \(CFErrorGetCode(error!)) \(CFErrorCopyDescription(error!) as String)")")
    }
    exit(0)
}

if CommandLine.arguments.count == 2 {
let hostCases: [(String, String)] = [
    ("localhost", "localhost"), ("localhost", "127.0.0.1"), ("localhost", "LOCALHOST"),
    ("wildcard", "a.example.test"), ("wildcard", "a.b.example.test"), ("wildcard", "example.test"),
    ("partial-wildcard", "foo.example.test"), ("partial-wildcard", "bar.example.test"),
    ("wildcard-localhost", "a.localhost"), ("wildcard-localhost", "localhost"),
    ("ip-as-dns", "127.0.0.1"),
    ("common-name-only", "localhost"), ("common-name-ip-only", "127.0.0.1"),
    ("common-name-beside-san", "localhost"),
    ("mismatch", "localhost"),
    ("expired", "localhost"), ("untrusted", "localhost"),
]
for (leaf, host) in hostCases {
    print("host \(leaf) \(host): \(evaluate(leaf, host: host))")
}
let beforeValidity = ISO8601DateFormatter().date(from: "2025-06-01T00:00:00Z")!
print("not-yet-valid localhost localhost: \(evaluate("localhost", host: "localhost", at: beforeValidity))")

var leafTrust: SecTrust?
SecTrustCreateWithCertificates([certificate("localhost")] as CFArray, SecPolicyCreateSSL(true, "localhost" as CFString), &leafTrust)
let trustCredential = URLCredential(trust: leafTrust!)
print("credential(trust:) persistence=\(trustCredential.persistence.rawValue) user=\(String(describing: trustCredential.user)) password=\(String(describing: trustCredential.password)) hasPassword=\(trustCredential.hasPassword)")
print("persistence raw values: none=\(URLCredential.Persistence.none.rawValue) forSession=\(URLCredential.Persistence.forSession.rawValue) permanent=\(URLCredential.Persistence.permanent.rawValue) synchronizable=\(URLCredential.Persistence.synchronizable.rawValue)")
}

final class Recorder: @unchecked Sendable {
    let lock = NSLock()
    var calls: [String] = []
    func add(_ call: String) { lock.withLock { calls.append(call) } }
    var all: [String] { lock.withLock { calls } }
}

typealias Answer = @Sendable (URLAuthenticationChallenge) -> (URLSession.AuthChallengeDisposition, URLCredential?)

final class SessionOnly: NSObject, URLSessionDelegate, @unchecked Sendable {
    let recorder = Recorder(); let answer: Answer
    init(_ answer: @escaping Answer) { self.answer = answer }
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        recorder.add("session:\(challenge.protectionSpace.authenticationMethod)")
        let (d, c) = answer(challenge); completionHandler(d, c)
    }
}

final class TaskOnly: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    let recorder = Recorder(); let answer: Answer
    init(_ answer: @escaping Answer) { self.answer = answer }
    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        recorder.add("task:\(challenge.protectionSpace.authenticationMethod)")
        let (d, c) = answer(challenge); completionHandler(d, c)
    }
}

final class Both: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    let recorder = Recorder(); let answer: Answer
    init(_ answer: @escaping Answer) { self.answer = answer }
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        recorder.add("session:\(challenge.protectionSpace.authenticationMethod)")
        let (d, c) = answer(challenge); completionHandler(d, c)
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        recorder.add("task:\(challenge.protectionSpace.authenticationMethod)")
        let (d, c) = answer(challenge); completionHandler(d, c)
    }
}

func startServer(_ leaf: String) -> (Process, URL) {
    let process = Process()
    let output = Pipe()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    process.arguments = ["openssl", "s_server", "-accept", "0", "-www",
                         "-cert", fixtures.appendingPathComponent("\(leaf).pem").path,
                         "-key", fixtures.appendingPathComponent("key.pem").path]
    process.standardOutput = output
    process.standardError = FileHandle.nullDevice
    try! process.run()
    var received = ""
    while !received.contains("ACCEPT") {
        let chunk = output.fileHandleForReading.availableData
        precondition(!chunk.isEmpty, "s_server exited: \(received)")
        received += String(decoding: chunk, as: UTF8.self)
    }
    let line = received.split(separator: "\n").first { $0.hasPrefix("ACCEPT") }!
    let port = Int(line.split(separator: ":").last!)!
    return (process, URL(string: "https://localhost:\(port)/")!)
}

func load(_ delegate: URLSessionDelegate, leaf: String = "localhost") async -> String {
    let (server, url) = startServer(leaf)
    defer { server.terminate(); server.waitUntilExit() }
    let configuration = URLSessionConfiguration.ephemeral
    configuration.timeoutIntervalForRequest = requestTimeout
    let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
    defer { session.invalidateAndCancel() }
    do {
        let (_, response) = try await session.data(from: url)
        return "status \((response as! HTTPURLResponse).statusCode)"
    } catch {
        return "error \((error as NSError).code)"
    }
}

let presented: Answer = { ($0.protectionSpace.serverTrust == nil ? .performDefaultHandling : .useCredential, $0.protectionSpace.serverTrust.map(URLCredential.init(trust:))) }
let dispositions: [(String, Answer)] = [
    ("performDefaultHandling", { _ in (.performDefaultHandling, nil) }),
    ("rejectProtectionSpace", { _ in (.rejectProtectionSpace, nil) }),
    ("cancelAuthenticationChallenge", { _ in (.cancelAuthenticationChallenge, nil) }),
    ("useCredential(nil)", { _ in (.useCredential, nil) }),
    ("useCredential(user none)", { _ in (.useCredential, URLCredential(user: "u", password: "p", persistence: .none)) }),
    ("useCredential(user forSession)", { _ in (.useCredential, URLCredential(user: "u", password: "p", persistence: .forSession)) }),
    ("useCredential(user permanent)", { _ in (.useCredential, URLCredential(user: "u", password: "p", persistence: .permanent)) }),
    ("useCredential(trust)", presented),
]
var cases: [String: () async -> String] = [:]
for (name, answer) in dispositions {
    cases["disposition \(name)"] = {
        let delegate = TaskOnly(answer)
        return "\(await load(delegate, leaf: "untrusted")) calls=\(delegate.recorder.all)"
    }
}
cases["disposition rejectProtectionSpace then trust"] = {
    let rejectThenTrust = Recorder()
    let delegate = TaskOnly { challenge in
        let first = rejectThenTrust.all.isEmpty
        rejectThenTrust.add("x")
        return first ? (.rejectProtectionSpace, nil) : presented(challenge)
    }
    return "\(await load(delegate, leaf: "untrusted")) calls=\(delegate.recorder.all)"
}
cases["level session-only"] = {
    let delegate = SessionOnly(presented)
    return "\(await load(delegate, leaf: "untrusted")) calls=\(delegate.recorder.all)"
}
cases["level task-only"] = {
    let delegate = TaskOnly(presented)
    return "\(await load(delegate, leaf: "untrusted")) calls=\(delegate.recorder.all)"
}
cases["level both"] = {
    let delegate = Both(presented)
    return "\(await load(delegate, leaf: "untrusted")) calls=\(delegate.recorder.all)"
}
cases["level both session-default"] = {
    let delegate = Both { challenge in (.performDefaultHandling, nil) }
    return "\(await load(delegate, leaf: "untrusted")) calls=\(delegate.recorder.all)"
}

cases["disposition useCredential(other trust)"] = {
    var other: SecTrust?
    SecTrustCreateWithCertificates([certificate("mismatch")] as CFArray, SecPolicyCreateSSL(true, "mismatch.invalid" as CFString), &other)
    let otherTrust = other!
    let delegate = TaskOnly { _ in (.useCredential, URLCredential(trust: otherTrust)) }
    return "\(await load(delegate, leaf: "untrusted")) calls=\(delegate.recorder.all)"
}

for leaf in ["expired", "mismatch", "untrusted", "common-name-only"] {
    cases["default-handling \(leaf)"] = {
        let delegate = TaskOnly { _ in (.performDefaultHandling, nil) }
        return "\(await load(delegate, leaf: leaf)) calls=\(delegate.recorder.all)"
    }
}

let publiclyTrusted = URL(string: "https://www.apple.com/")!
func loadPublic(_ delegate: URLSessionDelegate) async -> String {
    let configuration = URLSessionConfiguration.ephemeral
    configuration.timeoutIntervalForRequest = requestTimeout
    let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
    defer { session.invalidateAndCancel() }
    do {
        let (_, response) = try await session.data(from: publiclyTrusted)
        return "status \((response as! HTTPURLResponse).statusCode)"
    } catch {
        return "error \((error as NSError).code)"
    }
}
for (name, answer) in [
    ("performDefaultHandling", { _ in (.performDefaultHandling, nil) }),
    ("rejectProtectionSpace", { _ in (.rejectProtectionSpace, nil) }),
    ("useCredential(nil)", { _ in (.useCredential, nil) }),
] as [(String, Answer)] {
    cases["trusted-server \(name)"] = {
        let delegate = TaskOnly(answer)
        return "\(await loadPublic(delegate)) calls=\(delegate.recorder.all)"
    }
}

if CommandLine.arguments.count > 2 {
    let name = CommandLine.arguments[2]
    print("\(name): \(await cases[name]!())")
} else {
    for name in cases.keys.sorted() { print(name) }
}
