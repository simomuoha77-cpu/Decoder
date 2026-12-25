# JUAN APK DECODE

Android starter project for inspecting APK metadata and parsing decoded TXT/JSON VPN configuration exports.

## Features in this first build
- Open APK files using Android's document picker.
- Read package/version and declared permissions when Android can parse the manifest.
- List APK archive entries and scan accessible assets/text resources for protocol labels, hostnames, IPv4 strings and port-like values.
- Open TXT and JSON files; JSON keys are listed recursively.
- Credential-like field labels are identified while their values are not printed.
- Export the report to a text file.
- Offline operation; the app does not connect to extracted servers or execute imported APKs.

## Build
Open this folder in Android Studio, or run `gradle assembleDebug` with Android SDK 35 installed. GitHub Actions builds the debug APK on pushes to `main`/`master` or manually from Actions.

## Important limitations
This is static inspection, not a universal decompiler. APK binary XML/DEX and encrypted or obfuscated configuration are not guaranteed to be decoded. Inspect only apps and configurations you own or are authorized to analyze. Do not share live credentials or private certificates.
