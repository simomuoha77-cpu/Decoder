# Release notes — v2.19.5

## Extraction and evidence

- Added bounded DEX code-item reference inspection for selected string constants, method invokes and field references. Results include source method and conservative feature labels; this is not full decompilation or data-flow analysis.
- Extended nested APK/JAR/ZIP inspection to preserve inner entry paths and inspect nested DEX and ELF files.
- Added bounded ZIP member extraction to the automatic decoder and capped decompression in the analyzer convenience pass.
- Recorded automatic decode transformations by source, method, depth, output kind and output length without retaining duplicate raw credential-bearing text.
- Added COMPLETE/PARTIAL/TEMPLATE status and protocol association for extracted tweak records, including unnamed records.
- Tightened profile confirmation to require a plausible non-placeholder host and a non-empty protocol or valid port.
- Added support for V2Ray host field aliases and better host selection when one field is a placeholder but another is populated.

## Network classification

- Added placeholder/test classification for unspecified and local values.
- Added public DNS host and IP recognition, AWS/CloudFront SDK/cloud classification and IPv4 documentation-range recognition.
- Added explicit UI and JSON export separation for placeholders, private/reserved values, DNS resolvers, SDK/cloud endpoints and unconfirmed public candidates.

## UI and export

- Added dedicated automatic-decode/configuration-evidence and APK structure/DEX/native/JNI views.
- Added evidence detail drill-down.
- Added provenance/status/missing-field metadata for profiles and tweaks, decode-stage metadata, configuration asset evidence and classified network indicators to JSON exports.
- Kept legacy `Servers` and `Tweaks` arrays compatible; credential-like values remain redacted by default, including secret-like remote URL query parameters.
- Bound the displayed app version to generated `BuildConfig.VERSION_NAME`.

## Build and release

- CI validates resolved dependencies, runs Android lint and unit tests, builds the debug APK and uploads it as an artifact.
- CI optionally builds and uploads a signed release APK when all four release keystore secrets are configured.
- The repository root is the sole active Android project; stale nested project copies and backup folders were removed from the delivery package.

## Verification note

The modified pure Kotlin engines were compile-checked in the available environment and local smoke checks passed. A full Android Gradle build, Android unit-test task, GitHub Actions run and fresh REG Tunnel VPN APK regression test have not been completed in this environment. Do not treat this note as a passing CI or device-test report.
