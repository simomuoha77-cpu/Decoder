# v2.13.1 — stop flagging unrelated registrar/reference pages as "config endpoints"

Confirmed from a real "Scan Installed App" run against TCx Tunnel Plus
(v2.13.0 build): the 0.0.0.0 placeholder fix worked correctly — that profile
now shows as PARTIAL with reason "placeholder value: 0.0.0.0", not CONFIRMED.

But the "remote configuration references" list was full of noise: dozens of
country-code domain-registrar homepages (`nic.bo`, `nic.ci`, `kenic.or.ke`,
…) and, when "FETCH CONFIG" was tapped, it downloaded
`https://www.icann.org/resources/registries/gtlds/v2/gtlds.json` — ICANN's
public top-level-domain registry list, entirely unrelated to this app's VPN
configuration.

Root cause: `RemoteConfigEngine.findReferences()` treated any URL containing
`.php` or `.json` *anywhere* as a "likely configuration/server-list
endpoint" — and `OnlineConfigEngine.eligibleReferences()` had the same
blanket rule for auto-offering a URL for fetch. Since almost every ordinary
PHP-based website matches `.php`, and the bundled domain-validation data
Android apps commonly ship (a public-suffix-style list citing each
registrar's homepage) is exactly this shape, both heuristics lit up on
totally unrelated web pages.

Fixed by removing the blanket `.json`/`.php` extension match from both
places. A URL is now only treated as a plausible config endpoint when its
path actually contains the word "config" or "server", or matches the more
specific API-shaped pattern already in place
(`getServers`, `/api/`, `/config`, `server.php`/`server.json`, etc.). Ad SDK
and Firebase SDK reference detection are untouched.

## Verification

Same method as every prior change here (no Android SDK/Gradle/Kotlin
compiler available in this environment): manual review against call sites
and existing tests, a new test
(`RemoteConfigEngineTest.does not flag public suffix list registrar pages or unrelated json files`)
reproducing the exact noise from the real scan, and a brace/parenthesis
balance check across all 21 `.kt` files (`brace_diff=0, paren_diff=0`
everywhere). Please run `./gradlew testDebugUnitTest` and a real scan to
confirm before relying on this build.
