# JUAN APK Decoder 2.19.0

## Reg VPN configuration evidence upgrade

- Adds a dedicated configuration-asset inspection pass for VPN-related files under `assets/` and `res/raw/`.
- Identifies VLESS/VMess JSON templates with format placeholders so they are not misreported as populated server profiles.
- Identifies large Base64 high-entropy payloads and reports their source file, decoded size, entropy, and the fact that decryption keys/IVs or runtime access are still required.
- Explicitly flags OpenVPN profiles whose remote endpoint is `0.0.0.0` as placeholders.
- Adds a `CONFIGURATION ASSET EVIDENCE` section to the analysis report, keeping opaque payloads separate from confirmed VPN endpoints.
- Adds regression tests for templates, opaque payloads, OpenVPN placeholders, and unrelated files.

This release does not claim to decrypt server-side or app-runtime-encrypted data without the actual key and algorithm. It does not invent endpoints or test credentials.
