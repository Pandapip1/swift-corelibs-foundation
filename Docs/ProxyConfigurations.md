# Proxy configurations

`URLSessionConfiguration._proxies` is an ordered list of `_URLSessionProxy`
values, the HTTP CONNECT subset of Apple's `proxyConfigurations`. A module
that provides `Network`'s `ProxyConfiguration` maps it onto this list.

```swift
public struct _URLSessionProxy: Sendable, Hashable {
    public var host: String
    public var port: Int
    public var allowFailover: Bool = false
    public var excludedDomains: [String] = []
    public var matchDomains: [String] = []
    public init(httpCONNECTHost host: String, port: Int)
}
```

For each request, as Apple's `URLSession` does (measured on macOS 27.2.1):

- `localhost`, `localhost.` and loopback addresses connect directly;
- a proxy applies when its `matchDomains` is empty or contains the host, and
  its `excludedDomains` does not; a domain `b` (also written `.b` or `*.b`)
  covers `b` and every name ending in `.b`;
- with no applicable proxy, the request connects directly;
- applicable proxies are tried in order, through CONNECT for `http` and
  `https` alike, so the proxy resolves the name;
- when every applicable proxy is unreachable or refuses, the request connects
  directly if one of them allows failover, and otherwise fails with
  `NSURLErrorCannotConnectToHost` (unreachable) or
  `NSURLErrorNetworkConnectionLost` (refused).

With an empty list, libcurl's own proxy handling applies, as before.
