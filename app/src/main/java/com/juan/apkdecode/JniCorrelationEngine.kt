package com.juan.apkdecode

/** Exact-name JNI export matches. Dynamically registered JNI methods cannot be proven by this pass. */
data class JniCorrelation(
    val owner: String,
    val method: String,
    val prototype: String,
    val libraryEntry: String,
    val exportedSymbol: String
)

object JniCorrelationEngine {
    fun correlate(dexFiles: List<DexFileAnalysis>, libraries: List<NativeLibraryFinding>): List<JniCorrelation> {
        val exports = libraries.flatMap { lib -> lib.jniExports.map { lib to it } }
        val out = LinkedHashMap<String, JniCorrelation>()
        dexFiles.flatMap { it.methods }.filter { it.isNative }.forEach { method ->
            val owner = method.owner.removePrefix("L").removeSuffix(";")
            val expected = "Java_${mangle(owner)}_${mangle(method.name)}"
            exports.forEach { (lib, symbol) ->
                if (symbol == expected || symbol.startsWith(expected + "__")) {
                    val key = "${method.owner}->${method.name}${method.prototype}|${lib.entryName}|$symbol"
                    if (!out.containsKey(key)) out[key] = JniCorrelation(method.owner, method.name, method.prototype, lib.entryName, symbol)
                }
            }
        }
        return out.values.take(1000)
    }

    private fun mangle(value: String): String = buildString {
        value.forEach { c ->
            when {
                c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' -> append(c)
                c == '/' -> append('_')
                c == '_' -> append("_1")
                c == ';' -> append("_2")
                c == '[' -> append("_3")
                else -> append("_0").append(c.code.toString(16).padStart(4, '0'))
            }
        }
    }
}
