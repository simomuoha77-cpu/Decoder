# Reference APK static evidence

Input archive: `vhhhhh.zip` (contains `base.apk`)

SHA-256 of extracted `base.apk`:

`881183eb80b5869e084eaa6de9cf95911c818f5cdc6417d564bf2f5ddc8f272f`

## Archive layout observed

- DEX: `classes.dex`, `classes2.dex`
- Native ABI directories: `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`
- Native library basenames: `libbanten.so`, `libc++_shared.so`, `libcipherdex.so`, `libdatastore_shared_counter.so`, `libenzo.so`, `libxdcipher.so`

## Exported symbol evidence

ARM64 `libenzo.so` exposes 24 JNI exports. The exported names include methods for VPN-list URL retrieval (including SSH and OVPN variants), import-decrypt URL retrieval, native authentication URL construction, and encrypt/decrypt operations. AES ECB/CBC-related exported functions are also present.

ARM64 `libxdcipher.so` exposes six JNI exports, including `ClientSecrets.encryptString`, `ClientSecrets.decryptString`, `ClientSecrets.getSecret`, `ClientSecrets.getPassword`, and OpenTunnel native protection/integrity methods.

The same `libenzo.so` and `libxdcipher.so` symbol sets were observed in the ARMv7 copies. `libenzo.so` is architecture-matched in all four ABI directories. The `libxdcipher.so` entries under `x86` and `x86_64` are actually ELF64 AArch64 binaries (same Build ID as the arm64 copy), so the new decoder reports an ABI mismatch for those paths.

`libbanten.so` and `libcipherdex.so` did not expose matching exported JNI or protocol/configuration symbols in the symbol inspection performed. This does not prove they contain no relevant code; symbols may be stripped or registered dynamically.

## Scope and limits

This is static metadata and symbol-table evidence only. The reference APK was not installed or executed. No native function was invoked, no encryption key was recovered, and no remote service was contacted. Exported method names can identify likely responsibilities but do not prove the contents or format of any server profile. The existing DEX engine extracts the DEX string pool; it is not a full bytecode decompiler or control-flow/data-flow analyzer.
