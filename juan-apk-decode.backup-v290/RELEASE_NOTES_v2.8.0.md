# JUAN APK DECODE 2.8.0

## Added
- Bounds-checked DEX structural parser for string, type, prototype, method, and class tables.
- Class descriptors, method names/prototypes, access flags, code offsets, and native declaration counts.
- Protocol/API evidence hints from DEX class and method metadata.
- Exact JNI exported-symbol candidate correlation between DEX `native` declarations and ELF `Java_*` exports.
- JSON export sections `dexStructuralAnalysis` and `jniExportCorrelations`.
- Human-readable DEX class/method and JNI correlation report section.
- Unit tests for malformed input rejection and minimal valid DEX header handling.

## Limits
- This is structural DEX analysis, not full bytecode decompilation/disassembly or data-flow analysis.
- JNI matches require exported `Java_*` symbols; dynamically registered methods and stripped symbols may not be visible.
- Protocol detection is keyword evidence only, not proof of runtime use.
- Runtime-only or encrypted configuration cannot be reconstructed without the relevant runtime data and supported decoding format.
