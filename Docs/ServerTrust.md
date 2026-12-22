# Server trust challenges

`URLSession` raises an `NSURLAuthenticationMethodServerTrust` challenge during
the TLS handshake of every new HTTPS connection, as Apple's `URLSession` does:
to the session delegate's `urlSession(_:didReceive:completionHandler:)` when
the delegate implements it, otherwise to the task delegate's
`urlSession(_:task:didReceive:completionHandler:)`.

## How it works

`_CFURLSessionInterface` sets `CURLOPT_SSL_CTX_FUNCTION`, and that function
installs an OpenSSL certificate verification callback
(`SSL_CTX_set_cert_verify_callback`). The callback:

1. evaluates the presented chain with `X509_verify_cert` against the CA store
   libcurl loaded, including the host name or IP address of the URL;
2. passes the presented chain (DER) and the result to Foundation;
3. Foundation raises the challenge on the session's delegate queue and waits
   for the answer;
4. the answer decides whether the handshake continues.

The protection space has the URL's host, port and scheme, no realm,
`_serverCertificateChain` (the presented chain, leaf first) and
`_serverTrustFailure`, why the default evaluation failed (`nil` when the
chain is trusted): `expired`, `notYetValid`, `unknownIssuer`,
`hostnameMismatch`, `wrongUsage`, `validityPeriodTooLong` or `untrusted`.
The Apple names (`serverTrust`, `URLCredential(trust:)`,
`SecTrustEvaluateWithError`) belong to a `Security` module built on these,
which reports Apple's codes for each reason.

| Answer | Result |
|---|---|
| `.performDefaultHandling` | the default evaluation decides |
| `.rejectProtectionSpace` | the default evaluation decides |
| `.useCredential` with `nil` | the default evaluation decides |
| `.useCredential` with any credential | the connection is trusted |
| `.cancelAuthenticationChallenge` | the task fails with `NSURLErrorCancelled` |

Host names match the certificate's subject alternative names only: no
fallback to the subject common name, no partial wildcards (`f*.example.com`),
a wildcard covers exactly one label, and an IP address matches only an IP
address entry. A failed default evaluation fails the task with
`NSURLErrorServerCertificateHasBadDate` (expired),
`NSURLErrorServerCertificateNotYetValid` (not yet valid) or
`NSURLErrorServerCertificateUntrusted` (every other reason, as on Apple).
As on Apple, a leaf certificate issued from
2019-06-30T23:00:00Z must be valid for at most 825 days and one hour; earlier
leaves, intermediates and roots are exempt. Revocation is not checked.
Every transfer requires TLS 1.2 or later (`CURLOPT_SSLVERSION`).

## Costs

- FoundationNetworking links OpenSSL and needs libcurl built with its OpenSSL
  backend, the only backend whose `CURLOPT_SSL_CTX_FUNCTION` hands over an
  OpenSSL `SSL_CTX`.
- The verification callback runs on the session's work queue and blocks it
  until the delegate answers, so every other transfer of the session waits
  during that time. A delegate that never calls the completion handler stops
  the session.
- A resumed TLS session does not present certificates, so it raises no
  challenge; the trust decision of the connection that created the session
  stands.
