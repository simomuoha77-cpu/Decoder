# v2.14.0 — EXPERIMENTAL: live connection capture (no root needed)

New feature answering the recurring question in this project: for an app whose real server
and tweaks are fetched online at runtime, not shipped in the APK, static analysis alone can
never recover them. This adds a legitimate, non-root way to observe what the app itself
actually connects to.

## What it is

A new "CAPTURE LIVE CONNECTIONS (EXPERIMENTAL)" button. You pick one installed app; the tool
uses Android's standard `VpnService` API, scoped with `addAllowedApplication` so **only that
one app's traffic** is touched — every other app and the rest of the device keeps its normal
connection throughout.

For every connection that app attempts:
- The real destination IP and port are logged directly from the packet header — this always
  works, it needs no reply from us and cannot be broken by anything else in this feature.
- For UDP port 53 (DNS), the plaintext hostname being resolved is also captured.
- For TCP, the tool completes just enough of a fake TCP handshake (replying with its own
  SYN-ACK, then ACKing data as it arrives) so the app's TLS layer proceeds far enough to send
  its ClientHello — from which the real server hostname (SNI) is read, in plaintext, before
  any encryption begins.

## What it deliberately does NOT do

- It never installs, runs, or modifies any app — it only watches packets the chosen app sends
  after you open it yourself.
- It never decrypts TLS, never attempts to bypass certificate pinning, and never reads
  anything past the ClientHello.
- **While capture is running, the captured app's own connections will not actually succeed.**
  This is intentional, not a bug: this version only watches the handshake, it does not relay
  the connection through to the real server. You'll see the real destination logged here,
  but the app itself will show "connecting…" or a failure for as long as capture runs.
  Stopping capture restores its normal connectivity immediately.
- UDP-based tunnel protocols (OpenVPN/UDP, WireGuard, Hysteria, etc.) have their destination
  IP:port captured the same way as everything else, but are not relayed either — same
  limitation as above, just without a TLS-handshake-based hostname to also recover.

## Export and reporting

Captured results are kept in their own `liveCaptureEvents` section of the exported JSON,
explicitly labeled as runtime-observed data, never merged into or confused with
CONFIRMED/PARTIAL static profiles — this matches the existing rule that every recovered value
must say where it came from.

## Honesty about verification

This is, by a wide margin, the least-verifiable code in this entire project: it builds and
parses raw IPv4/TCP packets and computes Internet checksums by hand, with no Android device or
compiler available in the environment this was written in. Two categories of logic are at very
different confidence levels:

- **High confidence**: `TlsSniParser` and `DnsQueryParser` are pure byte-parsing logic with no
  Android dependency, verified the same way as this project's other parsers — hand-built
  synthetic test fixtures, manually traced byte-for-byte against the parser, with full unit
  test coverage (`TlsSniParserTest`, `DnsQueryParserTest`).
- **Low confidence, needs on-device verification**: `CaptureVpnService`'s packet construction
  and the TCP handshake state machine. The Internet-checksum algorithm and packet layout were
  reviewed carefully by hand, but this has never run against a real TUN interface or a real
  app's TCP stack. If it doesn't work first try, use "VIEW DIAGNOSTIC LOG" in the capture
  dialog (everything is logged to the app's own storage, readable in-app — no PC or `adb
  logcat` needed) and share that log so the issue can be diagnosed and fixed.

## Verification performed here

Brace/parenthesis balance check across all 28 `.kt` files (`brace_diff=0, paren_diff=0`
everywhere). No build or install was possible in this environment — please build, grant the
VPN permission prompt when asked, and try it against a real app.
