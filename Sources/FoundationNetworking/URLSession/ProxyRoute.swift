// This source file is part of the Swift.org open source project
//
// Copyright (c) 2026 Apple Inc. and the Swift project authors
// Licensed under Apache License v2.0 with Runtime Library Exception
//
// See https://swift.org/LICENSE.txt for license information
// See https://swift.org/CONTRIBUTORS.txt for the list of Swift project authors
//

#if canImport(SwiftFoundation) && !DEPLOYMENT_RUNTIME_OBJC
import SwiftFoundation
#else
import Foundation
#endif

#if os(Windows)
import WinSDK
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#elseif canImport(Android)
import Android
#endif

public struct _URLSessionProxy: Sendable, Hashable {
    public var host: String
    public var port: Int
    public var allowFailover: Bool = false
    public var excludedDomains: [String] = []
    public var matchDomains: [String] = []

    public init(httpCONNECTHost host: String, port: Int) {
        self.host = host
        self.port = port
    }
}

internal enum _ProxyRoute: Equatable {
    case proxy(host: String, port: Int)
    case direct
}

internal extension _URLSessionProxy {
    static func routes(toHost host: String, through proxies: [_URLSessionProxy]) -> [_ProxyRoute] {
        let name = normalized(host)
        guard !isLoopback(name) else { return [.direct] }
        let candidates = proxies.filter { $0.applies(to: name) }
        guard !candidates.isEmpty else { return [.direct] }
        let tunnels = candidates.map { _ProxyRoute.proxy(host: $0.host, port: $0.port) }
        return candidates.contains(where: \.allowFailover) ? tunnels + [.direct] : tunnels
    }

    private func applies(to name: String) -> Bool {
        let matched = matchDomains.isEmpty || matchDomains.contains { Self.domain($0, contains: name) }
        return matched && !excludedDomains.contains { Self.domain($0, contains: name) }
    }

    private static func domain(_ pattern: String, contains name: String) -> Bool {
        let domain = normalized(pattern.hasPrefix("*.") ? String(pattern.dropFirst(2)) : pattern)
        let bareDomain = domain.hasPrefix(".") ? String(domain.dropFirst()) : domain
        return name == bareDomain || name.hasSuffix("." + bareDomain)
    }

    private static func normalized(_ host: String) -> String {
        let lowercased = host.lowercased()
        return lowercased.hasSuffix(".") ? String(lowercased.dropLast()) : lowercased
    }

    private static func isLoopback(_ name: String) -> Bool {
        if name == "localhost" { return true }
        var ipv4 = in_addr()
        if inet_pton(AF_INET, name, &ipv4) == 1 {
            return UInt32(bigEndian: ipv4.s_addr) >> loopbackIPv4PrefixShift == loopbackIPv4FirstOctet
        }
        var ipv6 = in6_addr()
        if inet_pton(AF_INET6, name, &ipv6) == 1 {
            return withUnsafeBytes(of: &ipv6) { Array($0) } == loopbackIPv6
        }
        return false
    }

    private static let loopbackIPv4FirstOctet: UInt32 = 127
    private static let loopbackIPv4PrefixShift: UInt32 = 24
    private static let loopbackIPv6: [UInt8] = Array(repeating: 0, count: MemoryLayout<in6_addr>.size - 1) + [1]
}
