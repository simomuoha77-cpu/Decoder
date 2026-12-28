# JUAN APK Decoder 2.18.0

## Automatic decode bot
- Adds a bounded offline decode pipeline for URL-percent, Base64, hexadecimal, GZIP and ZLIB payloads.
- Re-feeds recovered text through the existing server-profile, tweak, host, IP, port and remote-config classifiers.
- Supports AES-CBC and AES-GCM envelopes only when the input explicitly contains a supported algorithm, key, IV/nonce and ciphertext.
- Does not brute-force keys, execute APK code, bypass Android Keystore, or claim success when the key material is unavailable.
- Applies depth, candidate-count, input-size and output-size limits to reduce memory and decompression-bomb risk.

## Network catalogue
- Adds searchable recovered network/server list, confirmed-only Recommended view, all-candidate view, tweak view and network-indicator view.
- Adds `.apks`, `.xapk` and `.zip` dispatch to archive analysis.
- All displayed entries come from scan findings; no fabricated servers or country labels are added.

## Build status
- Source changes prepared; Android Gradle build and device runtime verification are still required.
