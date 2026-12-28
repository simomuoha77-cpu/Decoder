# REG Tunnel VPN APK — regression baseline and retest status

## Historical baseline supplied for this project

Test application: `REG Tunnel VPN.apk`  
Package: `io.isvsoft.pub.regtunnelvpn`  
Version: `v1.11.27.1` (version code 102)

Reported baseline scan:

| Metric | Reported value |
|---|---:|
| APK size | approximately 28 MB |
| Archive entries | 1,063 |
| DEX files | 5 |
| Data scanned | approximately 30,527 KB |
| Read failures | 0 |
| Oversized entries skipped | 1 |

## Configuration evidence from the baseline

| APK entry | Evidence | Correct classification |
|---|---|---|
| `assets/configfile.json` | Approximately 566 KB, Base64-like and high entropy; no confirmed plaintext VPN profile recovered | Opaque/encrypted-or-compressed candidate; decryption key/IV or runtime transformation not established |
| `assets/custom1.json` | Format placeholders | Template, not a populated profile |
| `assets/custom2.json` | Format placeholders | Template, not a populated profile |
| `assets/v2inject.json` | Format placeholders | Template, not a populated profile |
| `res/raw/config.ovpn` | TCP port 1194, `remote 0.0.0.0` | OpenVPN placeholder; not a real server |
| `assets/geoip.dat` | Approximately 18.1 MB; previously skipped by the 10 MB asset cap | Large binary resource; its purpose must be established independently, not assumed to contain credentials |

Reported DEX/native indicators include OpenVPN, SSH, V2Ray, VMess, VLESS, WebSocket, TLS/SSL, UDP, WireGuard, Shadowsocks, DNS tunnelling, Hysteria and Trojan. These indicate protocol implementations or references, not populated server profiles for each protocol.

## Current source retest status

The REG Tunnel VPN APK is not included in this source ZIP. The current edited source has therefore **not** been run against that exact APK in this environment. The table above is the supplied historical baseline, not a claim that version 2.19.5 has passed a fresh regression run.

After deploying the source and building the APK, rerun the exact fixture and compare:

- profile counts and status (no promotion of templates/placeholders to confirmed);
- configuration asset findings and decoding stages;
- DEX method-body string, method and field references;
- nested/native library findings and JNI correlations;
- network classification for DNS, SDK/cloud, placeholder and candidate values;
- credential-redacted JSON export;
- read failures, oversized-entry details and scan cancellation behavior.

Do not report a server as reachable unless a separate connectivity test was actually performed.
