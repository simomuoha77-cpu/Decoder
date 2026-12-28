# Reg VPN fixture findings (JUAN APK Decoder 2.19.0)

Test input: user-provided `JUAN-APK-ANALYSIS.zip` containing `base.apk` and extracted APK resources.

| APK entry | Evidence | Correct interpretation |
|---|---|---|
| `res/raw/config.ovpn` | `proto tcp`, `remote 0.0.0.0 1194`, embedded CA certificate | OpenVPN template/placeholder. `0.0.0.0` is not a usable server endpoint. |
| `assets/custom1.json` | VLESS JSON with `%s` and `%d` format placeholders | Template, not a populated VLESS server. |
| `assets/custom2.json` | VLESS JSON with format placeholders | Template, not a populated VLESS server. |
| `assets/v2inject.json` | VLESS JSON with format placeholders | Template, not a populated VLESS server. |
| `assets/v2ray_config.json` | V2Ray runtime template/default configuration | Does not establish a real remote VPN endpoint by itself. |
| `assets/configfile.json` | 566,352 Base64 characters; 424,764 decoded bytes; approximately 8.00 bits/byte Shannon entropy; decoded bytes are not readable profile text | Opaque high-entropy payload. Likely encrypted or compressed; static evidence alone does not identify its key/IV or plaintext. |

The APK includes V2Ray/Go JNI-related code. This is evidence of a native tunnel engine, not proof that the bundled opaque payload can be decrypted offline. The decoder must report unknown/locked data honestly until the app's actual decode path and required key material are recovered from authorized runtime behavior.
