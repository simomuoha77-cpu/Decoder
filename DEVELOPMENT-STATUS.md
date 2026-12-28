# JUAN APK DECODE — development handover

## Source state

- Android project root: repository root (`app/`, `build.gradle.kts`, `settings.gradle.kts`).
- Application version: 2.19.5 / versionCode 27.
- CI: GitHub Actions installs JDK 17, Android platform 35/build-tools 35.0.0 and Gradle 8.9; it runs unit tests before `assembleDebug` and uploads the debug APK.
- The main screen version label uses generated `BuildConfig.VERSION_NAME` rather than a separately hardcoded version string.

## Changes in this source package

1. Added explicit placeholder/test network classification, including `0.0.0.0`, localhost, documentation IP ranges, public DNS resolvers and AWS/CloudFront infrastructure domains.
2. Added unit tests for those network classifications and profile protocol-specific required fields.
3. Added separate UI views for automatic-decode/configuration evidence and DEX/native/JNI evidence, including tap-through evidence details.
4. Added export metadata for configuration asset evidence, classified static network indicators, ports/protocol indicators and profile provenance/status/missing fields. The existing `Servers` compatibility array remains intact.
5. Added bounded DEX method-body reference scanning for selected `const-string`, invoke and instance/static field instructions. It records relevant strings, method calls, field references and coarse feature labels; it is not a full decompiler or data-flow analysis.
6. Added nested archive scanning with nested source paths, configuration evidence, DEX method/field references and ELF/JNI inspection. Nested size/count-limit skips and nested read failures are recorded instead of silently discarded.
7. Removed unbounded `readBytes()` decompression from the analyzer's convenience decode pass and bounded it to 2 MiB.
8. Added bounded ZIP member extraction to AutoDecodeBot (20 entries, 512 KiB per member, 2 MiB total output).
9. Replaced the configuration inspector's API-26 `java.util.Base64` dependency with a small platform-independent Base64 decoder so its scan path is compatible with minSdk 23.
10. Added decode-stage provenance (source, transformation, depth, output type/length) to the report, evidence screen and JSON metadata without retaining duplicate raw decoded credential text.
11. Added tweak recovery statuses (COMPLETE/PARTIAL/TEMPLATE) and optional protocol association; COMPLETE describes populated extracted fields, not a working connection.
12. Tightened profile confirmation: host must be plausible/non-placeholder and a non-empty protocol or valid port (1–65535) must be present. VLESS/VMess UUID, Trojan/Shadowsocks password, WireGuard public key and SSH username/auth requirements are checked when those protocols are identified. Added V2Ray host aliases and selection of a valid host when another host field is only a placeholder.
13. Added split-APK selection to installed-app scanning so split components are not silently omitted.
14. Added optional signed-release CI support when the four release keystore secrets are configured.
15. Removed stale duplicate project/backup directories from the delivery ZIP; the repository root is the sole active Android project.

## Verification performed in this environment

- Kotlin compilation succeeded for `DexStructureEngine.kt`, `NetworkClassifier.kt`, `ConfigArtifactInspector.kt` and `ProfileModel.kt` (using small compile-only stubs for external Android/JSON dependencies).
- Kotlin compilation succeeded for `AutoDecodeBot.kt` against minimal Android Base64 and JSON stubs.
- Local smoke checks passed for placeholder/DNS/AWS/documentation-IP classification, nested config-template recognition, opaque Base64 detection and bounded ZIP-entry extraction. Unit tests were added for ZIP decoding and explicit AES envelopes; they still require the full Android/JUnit task to execute.
- Full Android Gradle build and Android unit-test task were **not run**: this environment has no Android SDK/Gradle installation and cannot resolve the Gradle distribution host. GitHub Actions must still run on the deployment repository.
- The REG Tunnel VPN APK is not present in the supplied source ZIP. No new claim is made that the current edited code has been regression-tested against that APK.

## Remaining work requiring real build/runtime inputs

- Run the complete Gradle test and assemble tasks in GitHub Actions and fix any Android/Kotlin integration errors reported there.
- Run the exact REG Tunnel VPN APK through the resulting build and attach a fresh evidence-based report.
- If `assets/configfile.json` remains opaque, inspect the app's actual load/decode call chain and required runtime key source. Do not guess keys or claim plaintext recovery.
- Full DEX control-flow/data-flow analysis and Go/C/C++ native decompilation are not implemented by this static parser. These require a dedicated disassembler/decompiler integration or authorized runtime instrumentation.
- A signed release APK requires release keystore configuration via secure CI secrets. No keystore or signing credentials are included in this ZIP.
