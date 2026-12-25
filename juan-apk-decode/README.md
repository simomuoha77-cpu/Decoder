# JUAN APK DECODE

Android static APK/configuration analyzer. The analyzer does not install or execute imported APKs.

## Implemented analysis paths
- APK ZIP directory enumeration and independent per-entry reads (a damaged entry is logged and skipped rather than aborting the entire scan).
- DEX string-table extraction from every `classes*.dex` entry.
- Printable ASCII and UTF-16LE string extraction from binary resources and native libraries.
- Asset, raw-resource, text/config, JSON, XML, database-file and binary-file candidate scanning.
- GZIP and ZLIB candidate decompression where the input is supported.
- One-level nested ZIP/JAR/APK inspection with per-entry error handling.
- Structured JSON profile-object recognition and deduplication.
- Candidate hostname, IPv4, context-labelled port, protocol and payload/SNI marker reporting, explicitly labelled as unconfirmed indicators.
- Export of recovered structured profile objects as JSON.

## Important limits
This is static analysis, not a universal decryption or runtime instrumentation tool. It does not recover plaintext from arbitrary cryptographic encryption, execute app code, bypass login/access controls, or retrieve server data from remote services. DEX strings alone cannot reveal values assembled dynamically from code. A hostname or port candidate is not proof of a complete or working server profile. Credential-like values and private keys are not exported.

Build with Android Gradle Plugin and Kotlin using JDK 17. The repository does not include a Gradle wrapper; build verification must be performed in CI or an Android build environment.
