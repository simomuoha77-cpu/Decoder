# JUAN APK Decoder 2.19.1

- Restored and promoted server/profile extraction, tweak recovery, and network-indicator actions to the top of the home screen.
- Updated the home-screen version label to 2.19.1 so the installed build can be distinguished from older builds.
- Increased the APK assets scan limit from 10 MB to 24 MB, allowing Reg VPN's 18.5 MB `assets/geoip.dat` to be read.
- Added bounded printable-string extraction for large `.dat` assets to reduce memory use and avoid treating binary data as a huge UTF-8/compressed text blob.
- Preserved the existing DEX, profile, tweak, DNS/IP/port, archive browser, and experimental live-capture features.

Large geoip/geosite databases are scanned for readable indicators; they are not automatically treated as VPN server lists. Encrypted runtime-only values remain unavailable to static scanning unless their keys and plaintext are present in readable APK data.
