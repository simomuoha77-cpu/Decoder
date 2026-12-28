package com.juan.apkdecode

/**
 * One node shown at a given directory level of an archive browser: either a real file entry or
 * a directory synthesized from the path prefixes of the files underneath it. A zip/apk does not
 * have to carry an explicit entry for every directory it implies (many APKs have no standalone
 * "lib/" entry at all, only files like "lib/arm64-v8a/libfoo.so") - this is handled the same way
 * a real file browser handles it, by deriving directories from path prefixes, so a directory like
 * lib/ is always visible if anything lives under it, never silently skipped because of how the
 * zip happened to be written.
 */
data class ArchiveNode(
    val name: String,
    val fullPath: String,
    val isDirectory: Boolean,
    val sizeBytes: Long,
    val compressedSizeBytes: Long
)

/**
 * Pure, Android-independent logic for turning a flat list of zip entry paths into a browsable
 * directory tree, MT Manager style. Takes no java.util.zip types directly so it can be unit
 * tested without Robolectric or a real archive file.
 */
object ArchiveTree {

    /** Extensions treated as "this file is itself an archive you can open and browse into". */
    private val archiveExtensions = setOf("zip", "jar", "apk", "apks", "xapk", "aar")

    fun looksLikeArchiveByName(path: String): Boolean {
        val ext = path.substringAfterLast('.', "").lowercase()
        return ext in archiveExtensions
    }

    /**
     * The direct children of [dirPath] ("" for the archive root; otherwise a path that may or
     * may not have a trailing "/" - both are accepted). [allPaths] is every real entry path in
     * the archive exactly as the zip reader reports them (directory entries, if present, are
     * harmless - they just end up deduplicated with the synthesized version). [sizeOf] looks up
     * the uncompressed size for a given full file path; directories always report size 0.
     * [compressedSizeOf] is the same for the compressed/on-disk size, defaulting to -1 (unknown)
     * when not supplied - callers that don't track it can ignore this parameter entirely.
     */
    fun childrenOf(
        allPaths: List<String>,
        dirPath: String,
        sizeOf: (String) -> Long = { 0L },
        compressedSizeOf: (String) -> Long = { -1L }
    ): List<ArchiveNode> {
        val prefix = when {
            dirPath.isEmpty() -> ""
            dirPath.endsWith("/") -> dirPath
            else -> "$dirPath/"
        }
        val seen = LinkedHashMap<String, ArchiveNode>()
        for (raw in allPaths) {
            val path = raw.removePrefix("/")
            if (path.isEmpty() || !path.startsWith(prefix)) continue
            val rest = path.removePrefix(prefix)
            if (rest.isEmpty()) continue // this *is* dirPath's own explicit zip entry, not a child
            val slash = rest.indexOf('/')
            if (slash < 0) {
                val key = prefix + rest
                if (!seen.containsKey(key)) {
                    seen[key] = ArchiveNode(rest, key, false, sizeOf(key), compressedSizeOf(key))
                }
            } else {
                val name = rest.substring(0, slash)
                val key = prefix + name + "/"
                if (!seen.containsKey(key)) {
                    seen[key] = ArchiveNode(name, key, true, 0L, 0L)
                }
            }
        }
        // Directories first, then files, both alphabetical - the ordering MT Manager and most
        // file browsers use.
        return seen.values.sortedWith(compareBy({ !it.isDirectory }, { it.name.lowercase() }))
    }

    /** Human-readable size, matching the style already used elsewhere in this project's reports. */
    fun formatSize(bytes: Long): String = when {
        bytes < 0 -> "unknown size"
        bytes < 1024 -> "$bytes B"
        bytes < 1024 * 1024 -> "${bytes / 1024} KB"
        else -> String.format("%.1f MB", bytes / (1024.0 * 1024.0))
    }
}
