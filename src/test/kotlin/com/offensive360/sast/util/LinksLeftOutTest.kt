package com.offensive360.sast.util

import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.openapi.vfs.VfsUtil
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.openapi.vfs.newvfs.impl.VfsRootAccess
import com.intellij.testFramework.fixtures.BareTestFixtureTestCase
import com.offensive360.sast.api.O360ApiClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.util.zip.ZipFile

/**
 * Symbolic links are left out of what is collected and packed for a scan, so nothing from outside
 * the scanned folder is sent. The tests run the real collection (through the IDE file system) and
 * the real zip code on a folder that links to a file and to a directory outside it.
 */
class LinksLeftOutTest : BareTestFixtureTestCase() {
    private val secret = "SECRET-TEXT-FROM-OUTSIDE-THE-PROJECT"
    private lateinit var base: Path
    private lateinit var project: Path

    @Before
    fun createFolderWithLinks() {
        base = Files.createTempDirectory("o360-links-")
        VfsRootAccess.allowRootAccess(testRootDisposable, base.toString(), base.toRealPath().toString())
        project = base.resolve("project")
        Files.createDirectories(project.resolve("src"))
        Files.createDirectories(base.resolve("outside"))
        // base/secret.txt and base/outside/ are outside the project; the project links to both.
        Files.write(base.resolve("secret.txt"), "$secret\n".toByteArray())
        Files.write(base.resolve("outside").resolve("notes.txt"), "$secret\n".toByteArray())
        Files.write(project.resolve("app.js"), "console.log(\"app\");\n".toByteArray())
        Files.write(project.resolve("src").resolve("util.js"), "module.exports = 1;\n".toByteArray())
        Files.createSymbolicLink(project.resolve("id_rsa"), Paths.get("..", "secret.txt"))               // file outside, relative
        Files.createSymbolicLink(project.resolve("src").resolve("key.js"), base.resolve("secret.txt"))  // file outside, absolute
        Files.createSymbolicLink(project.resolve("linked"), Paths.get("..", "outside"))                 // directory outside
        Files.createSymbolicLink(project.resolve("src").resolve("again.js"), Paths.get("..", "app.js")) // file inside the project
        Files.createSymbolicLink(base.resolve("project-link"), Paths.get("project"))                    // the project itself
    }

    @After
    fun removeFolder() {
        // Files.walk does not follow links, so only the test folder itself is removed.
        Files.walk(base).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } }
    }

    @Test
    fun folderScanLeavesOutEveryLink() {
        val files = FileCollector.collectFolder(refresh(project))
        assertEquals(listOf("app.js", "src/util.js"), names(files, project))
        assertHoldsOnly(O360ApiClient.instance.createZip(files, "project"), listOf("app.js", "src/util.js"))
    }

    @Test
    fun folderOpenedThroughALinkIsPackedWithoutTheLinksInside() {
        val opened = base.resolve("project-link")
        val files = FileCollector.collectFolder(refresh(opened))
        assertEquals(listOf("app.js", "src/util.js"), names(files, opened))
        assertHoldsOnly(O360ApiClient.instance.createZip(files, "project"), listOf("app.js", "src/util.js"))
    }

    @Test
    fun singleFileScanOfALinkSendsNothing() {
        refresh(project)
        val fileSystem = LocalFileSystem.getInstance()
        val link = fileSystem.refreshAndFindFileByNioFile(project.resolve("id_rsa"))!!
        assertEquals(emptyList<File>(), FileCollector.collectSingleFile(link))
        val plain = fileSystem.refreshAndFindFileByNioFile(project.resolve("app.js"))!!
        assertEquals(listOf("app.js"), names(FileCollector.collectSingleFile(plain), project))
    }

    @Test
    fun zipLeavesOutALinkThatIsHandedToIt() {
        val files = listOf(project.resolve("app.js").toFile(), project.resolve("id_rsa").toFile())
        assertHoldsOnly(O360ApiClient.instance.createZip(files, "project"), listOf("app.js"))
    }

    private fun refresh(dir: Path): VirtualFile {
        val folder = LocalFileSystem.getInstance().refreshAndFindFileByNioFile(dir)!!
        VfsUtil.markDirtyAndRefresh(false, true, true, folder)
        return folder
    }

    /** Paths of the collected files below the scanned folder, with forward slashes. */
    private fun names(files: List<File>, root: Path): List<String> {
        val prefixes = listOf(root.toString(), root.toRealPath().toString())
        return files.map { file ->
            val prefix = prefixes.firstOrNull { file.path.startsWith(it) } ?: ""
            file.path.removePrefix(prefix).trimStart('/', '\\').replace('\\', '/')
        }.sorted()
    }

    private fun assertHoldsOnly(zip: File, expected: List<String>) {
        try {
            ZipFile(zip).use { archive ->
                val entries = archive.entries().toList()
                assertEquals(expected, entries.map { it.name }.sorted())
                for (entry in entries) {
                    val text = archive.getInputStream(entry).use { it.readBytes() }.toString(Charsets.UTF_8)
                    assertFalse("entry ${entry.name} holds the text of a file outside the project", text.contains(secret))
                }
            }
        } finally {
            zip.delete()
        }
    }
}
