# JUAN APK DECODE

Android static APK inspector and TXT/JSON configuration report tool.

## Included features
- Open APK files through Android's document picker without installing or executing them.
- Read package name, version, SDK targets, declared permissions, activities, services and receivers when Android can parse the package metadata.
- Inspect the ZIP central directory and list archive contents, including DEX, assets, resources, native libraries and metadata folders.
- Scan bounded text-like APK entries for protocol labels, hostnames, IPv4 strings, port-like values and credential-field labels.
- Isolate damaged compressed entries: a read error in one entry is recorded as a warning and does not automatically stop scanning other entries.
- Open TXT and JSON files; recursively list JSON keys and scan for configuration indicators.
- Export a plain-text report or a JSON-wrapped report.
- Keep credential-like JSON values out of the report. The app works offline and never connects to discovered servers.

## Build
The root `.github/workflows/android-apk.yml` builds `app-debug.apk` with Java 17, Android SDK 35 and Gradle 8.9, then uploads it as the `JUAN-APK-DECODE-debug` Actions artifact.

## Important limitations
This is static inspection, not a universal APK decompiler. Android binary XML, DEX instructions, encrypted values and obfuscated configuration are not fully decoded. APK archives with a damaged central directory may not be readable; damaged individual entries are reported separately when the archive index remains readable. Inspect only apps and configuration files you own or are authorized to analyze. Keep live credentials and private certificates private.
