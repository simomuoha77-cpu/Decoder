# JUAN APK DECODE v2.11.0

## VPN profile recovery upgrade
- Added protocol-aware extraction of common share links: VMess, VLESS, Trojan, Shadowsocks, ShadowsocksR, Hysteria/Hysteria2, TUIC, SOCKS and HTTP proxy URI schemes where parseable.
- Added parsers for OpenVPN text configurations and WireGuard configuration text.
- Scans APK-extracted text for supported VPN share links as well as JSON profile objects.
- Imported update-response/configuration text is now scanned for both structured JSON profiles and supported share links.
- Preserves the original URI in each recovered record and exports recovered fields into the existing JSON `Servers` schema.
- Added unit tests for VLESS/Trojan, VMess Base64, OpenVPN and WireGuard examples.
- Added an explicit UI label for importing an update response/configuration file.
- Version 2.11.0 (versionCode 12).

## Scope
This release parses data present in APK files or files the user explicitly imports. It does not silently intercept other apps' traffic, bypass TLS pinning, extract another app's private storage, or defeat encryption. Protected update payloads are decoded only when supplied in a supported plaintext/encoded format or when the authorized key/decryption method is available. Generic VPN apps may use proprietary protocols not covered here; unsupported data is reported rather than fabricated.
