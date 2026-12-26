# JUAN APK DECODE v2.12.1

- Fixes OpenVPN and WireGuard profile identity collision when both are parsed from one configuration file.
- Retains server and tweak extraction from v2.12.0.
- Version name: 2.12.1
- Version code: 14

The fix gives each inline protocol profile a distinct URI identity so the result map does not discard WireGuard after OpenVPN is parsed.
