# v2.13.0 — two accuracy bugs fixed, found from real scan output

Both bugs below were confirmed directly from real scans the user ran and shared
(`TCx Tunnel Plus.apk`, `UT Loop Lite VPN.apk`), not hypothetical.

## 1. Ad SDK / documentation URLs were being reported as VPN "partial profiles"

`ProfileUriEngine` treated bare `http://`/`https://` links as a supported VPN
share-link scheme, same as `vmess://`/`vless://`/etc. Any HTTP(S) URL found
anywhere in the APK — an XML namespace (`schemas.android.com`), a Unity Ads
video CDN link, a Vungle ad-config endpoint, a privacy-policy page — was being
synthesized into a fake "server profile" with `ServerProtocol: "http"`. On a
real scan of `UT Loop Lite VPN.apk` this produced 233 "partial profiles" that
were almost entirely ad-SDK and documentation noise, not VPN servers.

Fixed by removing `http`/`https` from the set of schemes `ProfileUriEngine`
treats as VPN share links. Genuine VPN/proxy link formats (`vmess://`,
`vless://`, `trojan://`, `ss://`, `ssr://`, `hysteria://`, `hysteria2://`,
`hy2://`, `tuic://`, `wireguard://`/`wg://`, `socks://`) are unaffected.
Ordinary HTTP(S) URLs are still surfaced — correctly — as remote
configuration references, never as a fabricated server profile.

## 2. Placeholder/dummy host values were allowed into CONFIRMED status

A real scan of `TCx Tunnel Plus.apk` reported a CONFIRMED profile with
`ServerIPHost: "0.0.0.0"` — a non-routable placeholder address, recovered from
an inline `.ovpn` asset reference. Neither `ProfileClassifier.classify()` nor
`ProfileUriEngine.classify()` checked the host value against any list of
template/placeholder values before deciding CONFIRMED vs PARTIAL.

Fixed with a new shared `PlaceholderValues.isPlaceholderHost()` check
(`0.0.0.0`, `127.0.0.1`, `localhost`, `::`, `example.com`/`.org`/`.net`,
`yourserver.com`, `changeme`, bracket/template-wrapped values like `[host]`
or `${HOST}`, and similar) used by both classifiers. A placeholder host now
always forces PARTIAL status with an explicit reason ("placeholder value:
0.0.0.0"), and can never be reported as CONFIRMED — matching the explicit
requirement that a dummy address like 0.0.0.0 must never be reported as a
confirmed remote server.

## Verification

No Android SDK/Gradle/Kotlin compiler is available in this environment, so
as with every previous change in this project, verification here was: careful
manual reading of the modified code against its call sites and existing
tests, plus a brace/parenthesis balance check across every `.kt` file
(`brace_diff=0, paren_diff=0` for all 14 files). No build or unit test run was
possible here — please run `./gradlew testDebugUnitTest` and a real scan to
confirm before relying on this build.
