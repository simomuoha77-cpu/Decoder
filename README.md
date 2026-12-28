# JUAN APK DECODE

**Android application version: 2.19.5 (versionCode 27)**

JUAN APK DECODE is an offline-first Android APK inspection and VPN-configuration evidence tool. It scans APK/archive resources without installing or executing the imported APK. It distinguishes recovered profile data from templates, placeholders, opaque assets, remote configuration references and ordinary network indicators.

## Build

The project is the Android Gradle project at the repository root (`settings.gradle.kts`, `build.gradle.kts`, `app/`). Do not build a backup subdirectory.

Requirements:
- JDK 17
- Android SDK platform 35 and build-tools 35.0.0
- Gradle 8.9 (Android Gradle Plugin 8.7.3)

GitHub Actions workflows are in `.github/workflows/`. Both workflows run `testDebugUnitTest`, then `clean assembleDebug`, verify the APK exists and upload `app/build/outputs/apk/debug/app-debug.apk` as an artifact. The displayed app version is read from `BuildConfig.VERSION_NAME`, which comes from `app/build.gradle.kts`.

To build locally where Gradle 8.9 is installed:

```bash
gradle --no-daemon testDebugUnitTest
gradle --no-daemon clean assembleDebug
```

The debug APK is created at `app/build/outputs/apk/debug/app-debug.apk`. A debug APK is not a signed production release. Configure `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS` and `ANDROID_KEY_PASSWORD` as protected GitHub Actions secrets before producing a distributable signed release APK. Without those secrets, CI intentionally produces only the debug artifact.

## Implemented analysis pipeline

- APK/archive entry enumeration and bounded reads with per-entry failure/oversize reporting.
- One-level nested ZIP/JAR/APK scanning with nested source paths retained; nested DEX and ELF entries are inspected too.
- JSON fragment discovery, profile-schema classification and tweak extraction.
- Base64/Base64URL, hex, URL-percent decoding, GZIP and ZLIB attempts; bounded ZIP member extraction; AES-CBC/GCM decryption only when an explicit key, IV/nonce and ciphertext are present in the inspected data.
- Configuration-asset inspection for templates, OpenVPN placeholders and high-entropy Base64-like opaque payloads.
- DEX string/type/prototype/method/class parsing plus bounded scanning of selected method-body `const-string` and invoke references. This is not a full disassembler/decompiler or data-flow engine.
- ELF header/symbol inspection and exact exported JNI-name correlation. Dynamic `RegisterNatives` mappings and stripped native symbols may remain unknown.
- SQLite inspection, remote-config reference detection, and static host/IP/port/protocol indicators.
- Static network classification for known public DNS resolvers, SDK/cloud/CDN domains, private/reserved/documentation addresses, placeholders/test values and unclassified public candidates.
- Separate server extraction, tweak extraction (complete/partial/template value status), automatic-decode stage/evidence and DEX/native evidence views.
- JSON export with credential-like values redacted by default. The explicit credential-export checkbox is required to include secrets.
- Experimental VPNService-based connection capture. This is not a transparent packet sniffer: while active it can interrupt the selected app's network path. The UI warns about this.

## Profile status rules

- **CONFIRMED**: required schema fields are present and the host is not a recognized placeholder. This confirms recovered profile data only; it does not test reachability.
- **PARTIAL**: a profile-like object exists but required fields are missing or placeholder-valued.
- **CANDIDATE**: an endpoint-like indicator lacks sufficient profile evidence.
- **TEMPLATE**: the asset contains format placeholders or template structure.
- **ENCRYPTED / UNAVAILABLE**: opaque configuration material is present but no supported key/IV/plaintext recovery was established.
- **INVALID / PLACEHOLDER**: unspecified, loopback, example, test or otherwise unusable values.

A hostname or IP found in a DEX string pool is never promoted to a confirmed profile by itself. Confirmation also checks protocol essentials where identifiable (for example, UUID for VLESS/VMess, password for Trojan/Shadowsocks, peer public key for WireGuard, and username plus password/key for SSH). An unclassified public IP is only a candidate. DNS resolver and SDK/cloud addresses are not reported as confirmed VPN servers.

## Important limits and honest reporting

- The analyzer does not execute the target APK and does not bypass Android Keystore, remote APIs, certificate pinning or application authentication.
- Encrypted configuration cannot be decrypted without the actual algorithm and required key material. It does not brute-force or guess secrets.
- Static DEX method-body analysis is a bounded reference scanner, not complete instruction semantics, call-graph reconstruction or taint/data-flow analysis.
- Native analysis is static ELF/symbol inspection. It does not decompile Go/C/C++ machine code.
- Runtime capture is experimental and must be performed only on apps/devices the operator is authorized to inspect.
- Large files are bounded for memory safety. Skipped files are reported with their source path and size/limit so they can be reviewed separately.
- No server is considered online unless a separate, explicit connectivity test is implemented and run; static recovery never implies reachability.

## Regression testing

Unit tests cover profile classification/redaction, configuration templates/opaque payloads, DEX structure parsing, network indicator classification, archive handling, DNS parsing, native ELF parsing and URI extraction. The REG Tunnel VPN APK itself is not included in this source ZIP. Before calling the project regression-tested against that APK, provide the exact APK and run it through the app or a controlled test harness. Existing `REGVPN-TEST-RESULTS.md` is historical fixture documentation, not proof that this edited source was run against the fixture in this environment.
