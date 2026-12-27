# v2.15.1 — reject implausible hosts from short-scheme share-link matches

## What triggered this

A real scan of REG Tunnel VPN.apk reported 2 "PARTIAL" profiles sourced from
`classes.dex` / `classes3.dex`, both with obviously garbled, nonsensical
`Name` values (mixed-script, 1–2 visible characters). No `ServerPort` was
recovered for either.

## Root cause

`ProfileUriEngine` recognizes VPN share links by a regex matching schemes
like `vmess://`, `vless://`, `trojan://`, `ss://`, `wg://`, etc. Several of
these schemes are very short (`ss`, `wg` are 2 characters). A DEX file's
string pool in a large app can hold 50,000+ unrelated strings — obfuscated
identifiers, base64 blobs, compiled resource tables. A short scheme prefix
can coincidentally appear inside one of these unrelated strings, and
`java.net.URI`'s parser is lenient enough that the remainder can still
resolve into *something* syntactically parseable as a host — without that
host ever having been a real server address.

This is exactly the kind of false positive the tool must never report as a
recovered profile, confirmed or partial: a value that only looks like a
server address because of where a regex happened to match, not because the
app's config actually contains one.

## Fix

Added `HostPlausibility.isPlausibleHost()` (`ProfileModel.kt`): rejects a
host that isn't a plausible IPv4 address, IPv6 literal, or ordinary
dot-separated hostname (ASCII letters/digits/hyphens only — no control
characters, no mixed/foreign script bytes, no stray punctuation). Wired
into `ProfileUriEngine`'s internal `classify()`: an implausible host is now
rejected outright (the match is dropped entirely), rather than being
reported as a PARTIAL profile with a nonsense name.

This only tightens an existing filter — it does not touch JSON-based
profile recovery (`ProfileClassifier`), which already requires several
exact schema field names to match before anything is classified at all, and
was not the source of this noise.

## What this does NOT change

- Real share links (`ss://`, `vmess://`, `trojan://`, etc.) with ordinary
  hostnames or IPs are unaffected — covered by
  `realVpnShareLinksAreStillRecognizedWithoutHttpScheme` and the new
  `plausibleHostsAreStillAccepted` test.
- The `res/raw/config.ovpn` → `client` profile in that same scan (host
  `0.0.0.0`) is untouched and correctly still reports PARTIAL via the
  existing placeholder-host check — that is the bundled default template,
  not noise, and it is disclosed honestly rather than hidden.
- Nothing about REG Tunnel VPN's actual saved/selected server was
  recoverable from this scan either way: `CONFIRMED PROFILES: 0` is
  unchanged and correct. That data lives in the native-decrypted
  `assets/configfile.json` or in MMKV after first launch, not as plaintext
  in the DEX string pool — see chat reply for what that scan result means
  in full.

## Tests added

- `hostWithNonAsciiScriptGarbageIsRejectedAsNoise` — reproduces the class of
  false match seen in the real scan (short scheme matching script-mixed
  garbage) and asserts it is dropped, not reported.
- `plausibleHostsAreStillAccepted` — direct unit coverage of
  `HostPlausibility.isPlausibleHost()` for ordinary hostnames, IPv4, IPv6,
  an invalid IPv4 (`999.1.1.1`), blank, and a control character.

## Verification

No Android SDK/Gradle/Kotlin compiler is available in this environment (as
in every prior release this session). Verified instead by:
- Full brace/paren balance check across all 30 `.kt` files (20 main + 10
  test) — all `brace_diff=0, paren_diff=0`.
- Manual trace of `HostPlausibility.isPlausibleHost()` against: a normal
  hostname, an IPv4, an IPv6 literal, an out-of-range IPv4 octet, an empty
  string, and a control character — all resolve to the expected result by
  hand.
- `ProfileUriEngine.classify()`'s new rejection path reached only after the
  existing blank-host/blank-protocol checks, so it cannot suppress a
  genuinely recovered profile that has a sane host — only one that already
  fails this stricter syntax check.

As always: this is a precision fix (fewer false positives), not a new
capability — it does not change what REG Tunnel VPN's real server data
requires to recover (native `.so` reverse engineering or a rooted pull of
its MMKV store), which remains out of scope for a static analyzer.
