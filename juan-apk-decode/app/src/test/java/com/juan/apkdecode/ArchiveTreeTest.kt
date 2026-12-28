package com.juan.apkdecode

import org.junit.Assert.*
import org.junit.Test

class ArchiveTreeTest {

    // A realistic flat entry list for an APK that, like REG Tunnel VPN's base.apk, has no
    // standalone "lib/" directory entry - only files underneath it.
    private val paths = listOf(
        "AndroidManifest.xml",
        "classes.dex",
        "classes2.dex",
        "resources.arsc",
        "assets/geoip.dat",
        "assets/configfile.json",
        "res/layout/activity_main.xml",
        "lib/arm64-v8a/libgojni.so",
        "lib/arm64-v8a/libv2ray.so",
        "lib/armeabi-v7a/libgojni.so",
        "META-INF/CERT.SF",
        "META-INF/CERT.RSA"
    )

    @Test fun rootLevelShowsTopLevelFilesAndSynthesizedDirectories() {
        val children = ArchiveTree.childrenOf(paths, "")
        val names = children.map { it.name }
        assertTrue(names.contains("assets"))
        assertTrue(names.contains("res"))
        assertTrue(names.contains("lib"))
        assertTrue(names.contains("META-INF"))
        assertTrue(names.contains("AndroidManifest.xml"))
        assertTrue(names.contains("classes.dex"))
        // directories must sort before files, matching MT Manager's layout
        val firstFileIndex = children.indexOfFirst { !it.isDirectory }
        val lastDirIndex = children.indexOfLast { it.isDirectory }
        assertTrue(lastDirIndex < firstFileIndex)
    }

    @Test fun libDirectoryIsVisibleEvenWithNoExplicitZipEntryForIt() {
        // This is exactly the real-world case that mattered: REG Tunnel VPN's base.apk had no
        // "lib/" entry of its own, only files under it. A browser that only lists explicit zip
        // entries would show no lib/ directory at all and make a real native library look absent.
        val children = ArchiveTree.childrenOf(paths, "")
        val lib = children.find { it.name == "lib" }
        assertNotNull(lib)
        assertTrue(lib!!.isDirectory)
    }

    @Test fun descendingIntoLibShowsAbiFolders() {
        val children = ArchiveTree.childrenOf(paths, "lib")
        val names = children.map { it.name }.toSet()
        assertEquals(setOf("arm64-v8a", "armeabi-v7a"), names)
        assertTrue(children.all { it.isDirectory })
    }

    @Test fun descendingIntoAbiFolderShowsTheActualSoFiles() {
        val children = ArchiveTree.childrenOf(paths, "lib/arm64-v8a")
        val names = children.map { it.name }.toSet()
        assertEquals(setOf("libgojni.so", "libv2ray.so"), names)
        assertTrue(children.all { !it.isDirectory })
    }

    @Test fun dirPathWithOrWithoutTrailingSlashGivesSameResult() {
        assertEquals(ArchiveTree.childrenOf(paths, "lib"), ArchiveTree.childrenOf(paths, "lib/"))
    }

    @Test fun sizeLookupIsAppliedToFileNodesOnly() {
        val sizes = mapOf("assets/geoip.dat" to 18_534_400L, "assets/configfile.json" to 579_000L)
        val children = ArchiveTree.childrenOf(paths, "assets", sizeOf = { sizes[it] ?: 0L })
        val geoip = children.find { it.name == "geoip.dat" }!!
        assertEquals(18_534_400L, geoip.sizeBytes)
        val assetsAtRoot = ArchiveTree.childrenOf(paths, "").find { it.name == "assets" }!!
        assertEquals(0L, assetsAtRoot.sizeBytes) // directories never report a size
    }

    @Test fun looksLikeArchiveByNameRecognizesNestedApksAndZips() {
        assertTrue(ArchiveTree.looksLikeArchiveByName("base.apk"))
        assertTrue(ArchiveTree.looksLikeArchiveByName("split_config.arm64_v8a.apk"))
        assertTrue(ArchiveTree.looksLikeArchiveByName("bundle.xapk"))
        assertTrue(ArchiveTree.looksLikeArchiveByName("bundle.apks"))
        assertFalse(ArchiveTree.looksLikeArchiveByName("libv2ray.so"))
        assertFalse(ArchiveTree.looksLikeArchiveByName("classes.dex"))
    }

    @Test fun formatSizeMatchesExistingReportStyle() {
        assertEquals("512 B", ArchiveTree.formatSize(512))
        assertEquals("3 KB", ArchiveTree.formatSize(3 * 1024))
        assertEquals("1.5 MB", ArchiveTree.formatSize((1.5 * 1024 * 1024).toLong()))
    }
}
