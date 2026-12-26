# JUAN APK DECODE

Android static-analysis tool that imports a VPN client APK (or a loose `.json`/`.txt`
configuration file) and recovers the VPN server profiles it ships with, in the same field
layout as the reference export (`MM TUNNEL_result (2).txt`). The app never installs or
executes the imported APK — everything here is a read of the archive's bytes.

## What's implemented

| Spec engine | Implementation |
|---|---|
| A. Archive/ZIP | `Analyzer.kt` enumerates every entry with `ZipFile`, reads each independently (one bad entry is logged and skipped, not fatal), and inspects one level of nested `.zip`/`.jar`/`.apk` entries. |
| B. DEX | `DexEngine.kt` reads the `classes*.dex` string pool directly from `string_ids`/`string_data_item` (every compiled string literal — keys, hosts, field names). This is **not** a bytecode disassembler; it cannot see values assembled only at runtime, and the code/docs say so. |
| C. JSON/XML | `JsonFragmentFinder.kt` isolates balanced-brace JSON fragments from arbitrary text (decompiled strings, decoded blobs, DB rows) and `ProfileClassifier.kt` walks them, preserving original field names/values. XML is handled as printable-string extraction only (see Limits). |
| D. Binary/encoding | `PrintableStringEngine` (ASCII + UTF-16LE runs) and `EncodingEngine` (Base64 and hex token detection + decode, kept only when the decoded text looks configuration-related). |
| E. Compression | GZIP and DEFLATE candidate decompression, bounded per-entry read sizes, and a compression-ratio guard that rejects entries that look like a zip-bomb. |
| F. Database | `DbEngine.kt` detects the SQLite file header, opens a private read-only copy, and scans tables whose columns match ≥2 schema field names. |
| G. Native libraries | ELF-embedded strings are extracted the same way as any other binary (printable-string scan). True ELF symbol-table parsing is **not** implemented — see Limits. |
| H. Resources | `assets/`, `res/raw/`, and other resource entries are scanned the same way as other archive entries. |
| 6. Remote config detection | `RemoteConfigEngine.kt` flags URLs that look like a server-list/config API, separately from confirmed profiles, and the report explains when an app's servers are most likely delivered at runtime instead of bundled. |
| 7/8. Live progress + sectioned results | `MainActivity` runs the scan on a background thread, posts per-entry progress (current engine, current file, percent, running confirmed/partial/failed counts) and supports cancellation. Results are shown in separate Confirmed / Partial / Configuration References / Embedded Databases / Candidate Indicators / Unsupported / Entry Errors sections (`ReportFormatter.kt`). |
| 9. JSON export | `JsonExporter.kt` reproduces the reference schema's field names and root metadata (`Version`, `DefOVPNUser`, etc. when present) exactly, with provenance under a separate `_JuanApkDecodeMeta` key so it never collides with what a VPN client would read. Sensitive-looking fields (passwords, UUIDs, certs, keys) are redacted by default; a checkbox lets the user explicitly include real values, since recovering them is the whole point of the tool. |
| 5. Profile recognition | `ProfileClassifier.kt` requires at least 3 schema fields **and** a recognised host field before anything is treated as a profile at all, then separately classifies CONFIRMED (has name + host + a protocol/port field) vs PARTIAL (missing one of those) — a bare IP/hostname found in text never becomes a profile on its own. |

## NeutroVPN result, corrected (v2.4.0) — it's not packed, and why the earlier guess was wrong

v2.3.0's "entries skipped as oversized" list named the 4 large files that got skipped on a real
scan: `lib/arm64-v8a/libxray.so` (~38.5MB), `libdnstt.so` (~11.9MB), `libhysteria1.so` (~16.9MB),
and `libopenvpn.so` (~6.5MB). Those are not a generic packer payload — they are **Xray-core,
dnstt, Hysteria and OpenVPN**, well-known, named open-source VPN/proxy engines, shipped as native
libraries (the usual way to bundle a Go-based tunnel implementation into an Android app via
gomobile/gobind). A real app-protection/packer uses an unrelated, generic loader name specifically
*to avoid* being identifiable like this — so seeing transparent, correctly-named engine binaries
is close to the opposite of packing evidence.

**The earlier "possible app protection/packing detected" conclusion in v2.3.0 was wrong, and is
retracted.** v2.4.0 fixes this two ways:

- A new engine-name check (`KNOWN_TUNNEL_ENGINE_BASENAMES` in `Analyzer.kt`) recognises common
  open-source tunnel engines (Xray/V2Ray, Hysteria, dnstt, OpenVPN, WireGuard, Shadowsocks, Trojan,
  NaiveProxy, Clash, sing-box, GOST, TUIC, Juicity, …) by their native-library filename and reports
  them in a new "NATIVE TUNNEL ENGINES DETECTED" section. When known engines are found, the old
  generic packing note is suppressed — this is exactly the situation it used to misfire on.
- A fresh explanation replaces it: with zero JSON-schema matches anywhere in cleartext, zero
  database records, and zero literal remote-config URLs, but legitimate native VPN engines *and* a
  heavy Firebase SDK footprint (Remote Config / Firestore / Realtime Database strings are present),
  the far more likely explanation is that NeutroVPN's actual server list is delivered to the app at
  runtime from a backend — plausibly Firebase-based — rather than shipped inside the APK at all.
  v2.4.0 adds SDK-reference detection to `RemoteConfigEngine.kt` so this is now flagged in its own
  right ("… SDK reference — no literal URL, delivered through the SDK itself") instead of silently
  producing zero hits.
- Separately, the "CANDIDATE NETWORK INDICATORS" hostname list was full of noise — reversed
  Java/Kotlin package names like `android.permission` and `androidx.startup` were being reported as
  if they were hostnames, because the old pattern only checked that the final segment was 2+
  letters. v2.4.0 adds a real-TLD allowlist so only dot-segments ending in an actual TLD
  (`.com`, `.net`, `.io`, `.ke`, …) are reported as candidate hosts.

**Honest bottom line**: this app most likely isn't packed at all. It bundles ordinary,
multi-protocol open-source tunnel engines in native code, and its real per-server configuration
(host, port, credentials) is most plausibly supplied to those engines at connect-time from a
backend this static scan cannot see — not hidden inside the APK in any encrypted form a static
tool could recover. If that is correct, recovering the actual server list would require either
intercepting live network traffic at connect-time or reverse-engineering the app's backend API —
both out of scope for a static-analysis tool by design, and neither attempted here.

## Memory fix (v2.2.0) — the actual cause of the OutOfMemoryError

v2.1.0's crash log was the diagnostic that found this: `OutOfMemoryError` inside
`StringBuilder.append`, on a real scan (1039 archive entries). The root cause was architectural,
not a size tweak: the analyzer kept every single entry's extracted text in a list for the whole
scan, and *then*, after the loop, concatenated all of that again into one more giant
`StringBuilder` for the hostname/IP/remote-config pass. On an APK with hundreds of resource and
native-library entries that's multiple full copies of a potentially huge amount of text alive at
once — an easy way to exceed a phone's ~192MB app heap.

Fixed by changing the shape of the pipeline, not just the limits:
- Each entry's extracted text is now scanned (for JSON profiles, hostnames, IPs, ports, protocols,
  remote-config references) and then immediately discarded — nothing keeps the raw text around
  after that entry is done. Only small, already-deduplicated result sets survive between entries.
- Database rows are walked directly as JSON objects instead of being serialized to text and
  re-parsed.
- Per-entry read caps were lowered (DEX 48MB→16MB, other entries 10MB→3MB, nested-archive entries
  4MB→2MB) — a dex string pool decodes into roughly double its byte size once it's Java `String`
  objects, so the old caps left very little headroom.
- `android:largeHeap="true"` was added as a second line of defence, not the fix itself.

## Crash visibility (v2.1.0)

A prior build could run through a full scan and then crash/exit instead of showing results.
Without a device log to diagnose the exact cause, this build is hardened so that **no future
crash is silent**:

- The scan's `catch` blocks now catch `Throwable`, not just `Exception` — an `OutOfMemoryError`
  or `StackOverflowError` (both plausible on a very large or adversarial APK) is now caught and
  shown on-screen instead of killing the process.
- The code that displays the finished result is itself wrapped in a `try`/`catch`, since a crash
  while *showing* the result is just as bad as a crash while producing it.
- A process-wide uncaught-exception handler (`CrashLog.kt`) writes the full stack trace to a file
  in app-private storage before any crash. If the app still dies some other way, that file is
  shown at the very top of the screen the next time the app opens — "THE APP CRASHED LAST TIME IT
  RAN" followed by the exact exception and stack trace. **Please copy and send that text** if you
  hit a crash again; it replaces guessing at the cause from here.
- The on-screen report (not the JSON export) is now capped at 250 rendered profiles and 400,000
  characters, since handing a multi-megabyte string to a single `TextView` was a second plausible
  cause of exactly this symptom (slow to lay out, or memory-heavy) on an APK that happens to carry
  a very large number of recovered entries.
- `ProfileClassifier` now caps the number of distinct profiles it collects at 4000 as a backstop,
  so a decoded/duplicated blob that looks like thousands of near-identical "profiles" can't drive
  memory and CPU use without bound.

## Honest limitations (please read before trusting a "no profiles found" result)

- **DEX analysis is string-pool extraction, not bytecode data-flow analysis.** If a server list is built at runtime (e.g. decrypted from an asset, or fetched and then assembled field-by-field in code), this tool will not reconstruct it. It will, however, usually still see the decrypted/decompressed result once it lands as a JSON-ish string somewhere.
- **Binary/compiled Android XML (AXML) is not structurally parsed.** `res/*.xml` entries inside an APK are almost always compiled binary XML, not plain text; this tool reads them as printable strings, not as a tag/attribute tree. Config values stored as plain key/value pairs inside those strings are still often recoverable; XML resources with the data split across many separate binary-encoded attributes may not be.
- **Native libraries (`lib/*.so`) are not parsed as ELF.** No symbol table, section header, or relocation parsing — only the same printable-string scan as any other binary entry. A config a native library builds internally before returning a value to Java is invisible to this tool.
- **SQLCipher-encrypted or otherwise non-standard SQLite files will fail to open**, and the report says so per-file rather than silently showing nothing.
- **Strong encryption of the profile data defeats this tool by design.** It does not attempt to break encryption, and that's intentional, not a bug to fix.
- A hostname, IP, or port found anywhere in the APK is **always** reported only as a "candidate indicator," never promoted to a profile — only objects that structurally match the schema (≥3 known fields, including a host field) become CONFIRMED/PARTIAL.

## Build

The repository has no Gradle wrapper checked in (same as before this change) — build with Android Studio (Giraffe+ with AGP/Kotlin matching the versions in `build.gradle.kts`) or via the included GitHub Actions workflow (`.github/workflows/build-apk.yml`), which installs its own Gradle 8.9 + JDK 17 + Android SDK 35 and runs `assembleDebug`. Push this project to a GitHub repo (or run the workflow via `workflow_dispatch`) to produce `app-debug.apk` as a build artifact. A release build needs your own signing config added to `app/build.gradle.kts` (none is included, since a signing key is yours to provide, not something to fabricate here).

## Automated tests

`app/src/test/java/com/juan/apkdecode/` has JUnit4 tests for every engine that has no Android
framework dependency at runtime: `DexEngineTest` (hand-built synthetic DEX string pool),
`ProfileClassifierTest`, `EnginesTest` (JSON fragment isolation, candidate indicators, remote
config detection, SQLite header detection). Run them with `./gradlew test` (or `gradle test`
with no wrapper) once the project is opened in an environment with the Android Gradle Plugin —
they run on the JVM, no emulator or device needed. **These tests could not actually be executed
from the environment that produced this change** (no Android SDK/Gradle available there); they
are reviewed by hand for correctness against the engine logic but have not been run. Please run
`./gradlew test` yourself and treat that as the first verification step.

`MainActivity`, `Analyzer`, `DbEngine`'s actual database I/O, and `EncodingEngine`'s Base64
decoding depend on Android framework classes and need an instrumented test (a device or
emulator) or Robolectric to exercise automatically; none is included yet.

## Testing against real APKs

This change was written and reasoned about without access to `NeutroVpn-signed.apk` or the
`Netflix Premium.apk` mentioned in the brief — neither file was attached to the conversation that
produced it, only `MM TUNNEL_result (2).txt` (used to confirm the exact export schema above) and
the existing source project. **No claim is made that this build recovers NeutroVPN's servers or
reproduces the prior ZIP-handling failure fix** — that still needs to be run against the actual
APK. If you attach `NeutroVpn-signed.apk` (and, ideally, the Netflix APK that triggered the
earlier ZIP bug) in a follow-up, the next pass can run the analyzer's logic against them directly
and report real, verified results instead of a description of what the code is supposed to do.

## Security notes

- The original APK file is only read, never modified, installed, or executed.
- Nested archive and compressed-entry reads are bounded (size caps, entry-count caps, a
  compression-ratio check) to avoid memory exhaustion from a crafted entry.
- SQLite inspection opens databases read-only from a private cache copy.
- Credential-like fields are redacted in the UI report and in JSON export unless the user
  explicitly opts in to including real values for the files they are scanning on their own
  device — nothing is ever uploaded anywhere by this app.

## Version 2.5.0 — online configuration retrieval and larger native inspection

This source update adds an explicit user-confirmed HTTPS configuration fetch action. The user must supply or confirm an authorized configuration URL; discovered endpoints are not contacted automatically. The response is size-limited (10 MB), parsed using the existing configuration/profile parser, and displayed with its source host. HTTPS is required. This initial connector supports unauthenticated GET endpoints only; authenticated APIs, POST request bodies, provider-specific SDKs, pagination, and backend-specific signing require the API documentation and authorized credentials.

APK scanning limits were raised for DEX (32 MB), assets (16 MB), ordinary entries (8 MB), and native `.so` libraries (48 MB). Native libraries are still inspected through bounded static string extraction; this release does not claim full ELF symbol/data-flow analysis or arbitrary encrypted-payload decryption.

Build with Java 17, Gradle 8.9 and Android SDK 35 using `gradle assembleDebug` from this directory. A successful build has not been verified in the authoring environment because the Android SDK/Gradle toolchain is not installed there.
