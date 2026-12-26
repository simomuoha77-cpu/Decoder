# JUAN APK DECODE 2.9.0

## Focused MM TUNNEL-style profile recovery fixes
- Recover the top-level `Servers` JSON document when exported `.txt` files contain a bot banner or other text before the JSON. This also preserves root metadata such as `Version`, `ReleaseNotes`, default credentials, certificates, and `Networks` when present.
- Recursively redact credential-like values in nested JSON objects and arrays by default, including nested certificate/config objects and network records. Explicitly enabling sensitive-value export preserves the original values.
- Preserve the original profile field names and values; no missing server values are fabricated.

## Limits
- Recovery still depends on the APK actually containing the profile data in a supported readable/decoded form. Runtime-only, server-side, keystore-protected, or unsupported encrypted data cannot be reconstructed from static APK bytes alone.
