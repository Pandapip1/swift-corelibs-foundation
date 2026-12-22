// This source file is part of the Swift.org open source project
//
// Copyright (c) 2026 Apple Inc. and the Swift project authors
// Licensed under Apache License v2.0 with Runtime Library Exception
//
// See https://swift.org/LICENSE.txt for license information
// See https://swift.org/CONTRIBUTORS.txt for the list of Swift project authors
//

#if canImport(Glibc)

import Glibc

private let loopback = "127.0.0.1"
private let headerTerminator: [UInt8] = Array("\r\n\r\n".utf8)
private let readChunkSize = 65536

private func loopbackSocket() -> (descriptor: Int32, port: Int) {
    let descriptor = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
    var address = sockaddr_in()
    address.sin_family = sa_family_t(AF_INET)
    address.sin_addr.s_addr = inet_addr(loopback)
    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
    withUnsafeMutablePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            precondition(bind(descriptor, $0, length) == 0)
            precondition(getsockname(descriptor, $0, &length) == 0)
        }
    }
    return (descriptor, Int(UInt16(bigEndian: address.sin_port)))
}

private func connectToLoopback(port: Int) -> Int32? {
    let descriptor = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
    var address = sockaddr_in()
    address.sin_family = sa_family_t(AF_INET)
    address.sin_addr.s_addr = inet_addr(loopback)
    address.sin_port = UInt16(port).bigEndian
    let connected = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
        }
    }
    guard connected else {
        close(descriptor)
        return nil
    }
    return descriptor
}

private func sendAll(_ bytes: [UInt8], to descriptor: Int32) {
    var sent = 0
    while sent < bytes.count {
        let written = bytes[sent...].withUnsafeBytes { send(descriptor, $0.baseAddress, $0.count, Int32(MSG_NOSIGNAL)) }
        guard written > 0 else { return }
        sent += written
    }
}

private func pipeBytes(from source: Int32, to destination: Int32) {
    var buffer = [UInt8](repeating: 0, count: readChunkSize)
    while true {
        let count = buffer.withUnsafeMutableBytes { recv(source, $0.baseAddress, $0.count, 0) }
        guard count > 0 else { break }
        sendAll(Array(buffer[..<count]), to: destination)
    }
    shutdown(destination, Int32(SHUT_WR))
}

final class TestConnectProxy: @unchecked Sendable {
    enum Mode {
        case tunnel
        case refuse
    }

    let port: Int
    private let listener: Int32
    private let mode: Mode
    private let lock = NSLock()
    private var received: [String] = []

    init(mode: Mode) {
        (listener, port) = loopbackSocket()
        self.mode = mode
        precondition(listen(listener, SOMAXCONN) == 0)
        Thread.detachNewThread { [self] in acceptConnections() }
    }

    var requests: [String] {
        lock.withLock { received }
    }

    func stop() {
        shutdown(listener, Int32(SHUT_RDWR))
        close(listener)
    }

    private func acceptConnections() {
        while true {
            let client = accept(listener, nil, nil)
            guard client >= 0 else { return }
            Thread.detachNewThread { [self] in handle(client) }
        }
    }

    private func handle(_ client: Int32) {
        defer { close(client) }
        var head: [UInt8] = []
        var buffer = [UInt8](repeating: 0, count: readChunkSize)
        while !head.ends(with: headerTerminator) {
            let count = buffer.withUnsafeMutableBytes { recv(client, $0.baseAddress, 1, 0) }
            guard count > 0 else { return }
            head.append(buffer[0])
        }
        let requestLine = String(decoding: head, as: UTF8.self).components(separatedBy: "\r\n")[0]
        lock.withLock { received.append(requestLine) }
        let parts = requestLine.split(separator: " ")
        guard mode == .tunnel, parts.count == 3, parts[0] == "CONNECT",
              let port = parts[1].split(separator: ":").last.flatMap({ Int($0) }),
              let upstream = connectToLoopback(port: port) else {
            sendAll(Array("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8), to: client)
            return
        }
        defer { close(upstream) }
        sendAll(Array("HTTP/1.1 200 Connection established\r\n\r\n".utf8), to: client)
        let reverseDone = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            pipeBytes(from: upstream, to: client)
            reverseDone.signal()
        }
        pipeBytes(from: client, to: upstream)
        reverseDone.wait()
    }
}

final class UnreachableProxyPort {
    let port: Int
    private let descriptor: Int32

    init() {
        (descriptor, port) = loopbackSocket()
    }

    func release() {
        close(descriptor)
    }
}

private extension Array where Element == UInt8 {
    func ends(with suffix: [UInt8]) -> Bool {
        count >= suffix.count && Array(self[(count - suffix.count)...]) == suffix
    }
}

#endif
