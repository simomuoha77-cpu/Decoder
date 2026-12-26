# JUAN APK DECODE v2.12.0

## Server and tweak extraction
- Adds a separate `Tweaks` collection to exports so named payload/SNI/proxy tweak objects are not incorrectly mixed into server records.
- Detects tweak objects only when a named object contains recognizable tweak data keys such as Payload, SNI, BugHost, CustomProxy, HostHeader, or Request.
- Preserves the original tweak fields and records the APK/config source entry.
- Adds recovered tweak counts and source details to scan reports and JSON metadata.
- Applies the same server + tweak extraction to imported JSON/TXT configuration exports.

## Larger native engine inspection
- Raises the per-entry scan cap for native `.so` libraries to 48 MB, allowing large bundled tunnel engines to be inspected rather than automatically skipped at the previous 3 MB limit.
- This remains static inspection; it does not read another app's private runtime data or decrypt an unknown protected profile format.

## Important limits
- Profiles downloaded after installation must be supplied through an app-supported export or an authorized configuration response/file. Installed-app APK scanning alone cannot read another app's private storage on a standard non-rooted Android device.
- Server and tweak values are only exported when found in readable source data. JUAN does not fabricate missing hosts, ports, credentials, payloads, or SNI values.

## Build
- Version code: 13
- Version name: 2.12.0
- GitHub Actions builds with Android SDK 35 and Java 17; no Android SDK download is required in Termux.
