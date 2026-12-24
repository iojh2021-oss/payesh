package app.payesh

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.OutputStream
import java.security.SecureRandom

class QuarantineTest {
    private val rnd = SecureRandom()
    private fun bytes(n: Int) = ByteArray(n).also { rnd.nextBytes(it) }
    private val key = bytes(32)
    private val prefix = bytes(4)
    private val aad = "header".toByteArray()

    private fun enc(plain: ByteArray): ByteArray {
        val o = ByteArrayOutputStream()
        Aead.encrypt(key, prefix, aad, ByteArrayInputStream(plain), o)
        return o.toByteArray()
    }

    private fun dec(ct: ByteArray, k: ByteArray = key): ByteArray {
        val o = ByteArrayOutputStream()
        Aead.decrypt(k, prefix, aad, ByteArrayInputStream(ct), o)
        return o.toByteArray()
    }

    private fun assertRejected(block: () -> Unit) {
        try { block(); fail("should have been rejected") } catch (_: AeadException) { }
    }

    // ---------------------------------------------------------------- AEAD stream
    @Test fun aeadRoundTripAtChunkBoundaries() {
        for (n in listOf(0, 1, 15, 16, 17, Aead.CHUNK - 1, Aead.CHUNK, Aead.CHUNK + 1, 2 * Aead.CHUNK, 2 * Aead.CHUNK + 5, 200_000)) {
            val p = bytes(n)
            assertArrayEquals("size $n", p, dec(enc(p)))
        }
    }

    @Test fun aeadDetectsEverySingleByteFlipInASmallStream() {
        val ct = enc(bytes(300))
        for (i in ct.indices) {
            val bad = ct.copyOf(); bad[i] = (bad[i].toInt() xor 1).toByte()
            assertRejected { dec(bad) }
        }
    }

    @Test fun aeadDetectsTruncationReorderingAndAppending() {
        val ct = enc(bytes(3 * Aead.CHUNK + 10))
        assertRejected { dec(ct.copyOf(ct.size - 1)) }                       // cut inside the last chunk
        val chunk = 4 + Aead.CHUNK + Aead.TAG
        assertRejected { dec(ct.copyOf(chunk * 3)) }                          // whole last chunk removed: the new end has no "last" flag
        assertRejected { dec(ct + byteArrayOf(0)) }                           // anything after the last chunk
        val swapped = ct.copyOf()
        System.arraycopy(ct, chunk, swapped, 0, chunk); System.arraycopy(ct, 0, swapped, chunk, chunk)
        assertRejected { dec(swapped) }                                       // chunks 0 and 1 swapped
        assertRejected { dec(ct, bytes(32)) }                                 // wrong key
        assertRejected { Aead.decrypt(key, bytes(4), aad, ByteArrayInputStream(ct), ByteArrayOutputStream()) } // wrong nonce prefix
        assertRejected { Aead.decrypt(key, prefix, "other".toByteArray(), ByteArrayInputStream(ct), ByteArrayOutputStream()) } // wrong header
    }

    // ---------------------------------------------------------------- vault blob + container
    private val wrapper = SoftKeyWrapper(bytes(32))

    private fun entries(vararg f: Pair<String, ByteArray>) = f.map { (n, d) -> ContainerEntry(n, d.size.toLong()) { ByteArrayInputStream(d) } }

    private fun sealToBlob(list: List<ContainerEntry>): ByteArray {
        val o = ByteArrayOutputStream()
        VaultFormat.blobWriter(wrapper, o).use { Container.write(list, it) }
        return o.toByteArray()
    }

    private fun readBack(blob: ByteArray, w: KeyWrapper = wrapper): Map<String, ByteArray> {
        val plain = ByteArrayOutputStream()
        VaultFormat.readBlob(w, ByteArrayInputStream(blob), plain)
        val got = LinkedHashMap<String, ByteArray>()
        Container.read(ByteArrayInputStream(plain.toByteArray()), object : Container.Sink {
            override fun file(path: String, size: Long): OutputStream = object : ByteArrayOutputStream() {
                override fun close() { super.close(); got[path] = toByteArray() }
            }
        })
        return got
    }

    @Test fun vaultBlobKeepsFilesAndFoldersIntact() {
        val a = bytes(70_000); val b = ByteArray(0); val c = bytes(5)
        val got = readBack(sealToBlob(entries("report.pdf" to a, "dir/empty.txt" to b, "dir/sub/x.bin" to c)))
        assertEquals(listOf("report.pdf", "dir/empty.txt", "dir/sub/x.bin"), got.keys.toList())
        assertArrayEquals(a, got["report.pdf"]); assertArrayEquals(b, got["dir/empty.txt"]); assertArrayEquals(c, got["dir/sub/x.bin"])
    }

    @Test fun vaultBlobRejectsTamperingAndAForeignKey() {
        val blob = sealToBlob(entries("a" to bytes(1000)))
        for (i in listOf(0, 4, 5, 8, 40, blob.size / 2, blob.size - 1)) {
            val bad = blob.copyOf(); bad[i] = (bad[i].toInt() xor 0x20).toByte()
            try { readBack(bad); fail("tampering at $i was not detected") } catch (_: IOException) { }
        }
        try { readBack(blob, SoftKeyWrapper(bytes(32))); fail("foreign key accepted") } catch (_: AeadException) { }
        // a blob with one extra header byte or cut short must not be accepted either
        try { readBack(blob.copyOf(20)); fail("truncated blob accepted") } catch (_: IOException) { }
    }

    @Test fun containerRefusesPathsThatCouldEscapeTheDestination() {
        for (bad in listOf("", "/etc/passwd", "../x", "a/../b", "a//b", "./a", "a/.", "a\\b", "a\u0000b", "x".repeat(2000))) assertNull(bad, Container.safePath(bad))
        assertEquals("a/b.txt", Container.safePath("a/b.txt"))
        try { Container.write(entries("../evil" to bytes(1)), ByteArrayOutputStream()); fail("unsafe path written") } catch (_: IOException) { }
        // and a hostile container must be refused when it is READ: forge one by hand
        val forged = ByteArrayOutputStream()
        java.io.DataOutputStream(forged).apply { write("PQAR".toByteArray()); writeByte(1); writeByte(1); writeShort(7); write("../evil".toByteArray()); writeLong(1); writeByte(9); writeByte(0) }
        try {
            Container.read(ByteArrayInputStream(forged.toByteArray()), object : Container.Sink { override fun file(path: String, size: Long): OutputStream = throw AssertionError("sink must not be reached") })
            fail("unsafe path read")
        } catch (_: IOException) { }
    }

    @Test fun containerNoticesFilesThatChangeWhileTheyAreRead() {
        val shorter = ContainerEntry("a", 10) { ByteArrayInputStream(ByteArray(4)) }
        val longer = ContainerEntry("a", 4) { ByteArrayInputStream(ByteArray(10)) }
        try { Container.write(listOf(shorter), ByteArrayOutputStream()); fail() } catch (_: IOException) { }
        try { Container.write(listOf(longer), ByteArrayOutputStream()); fail() } catch (_: IOException) { }
    }

    // ---------------------------------------------------------------- post-quantum sealed export
    @Test fun pqSealRoundTripAndRejections() {
        assertTrue("ML-KEM must be available in the bundled Bouncy Castle: ${PqSeal.lastError}", PqSeal.available())
        val keys = PqSeal.generate()
        assertEquals(PqSeal.KEM_PK + 32, keys.publicKey.size)
        for (n in listOf(0, 1, 100_000)) {
            val p = bytes(n)
            val sealed = ByteArrayOutputStream()
            PqSeal.seal(keys.publicKey, ByteArrayInputStream(p), sealed)
            val out = ByteArrayOutputStream()
            PqSeal.open(keys.secretKey, ByteArrayInputStream(sealed.toByteArray()), out)
            assertArrayEquals("size $n", p, out.toByteArray())
        }
        val p = bytes(5000)
        val sealed = ByteArrayOutputStream().also { PqSeal.seal(keys.publicKey, ByteArrayInputStream(p), it) }.toByteArray()
        val other = PqSeal.generate()
        assertRejected { PqSeal.open(other.secretKey, ByteArrayInputStream(sealed), ByteArrayOutputStream()) }          // someone else's key
        for (i in listOf(2, 20, 100, 1000, 1140, sealed.size - 1)) {                                                       // header or body damaged
            val bad = sealed.copyOf(); bad[i] = (bad[i].toInt() xor 1).toByte()
            assertRejected { PqSeal.open(keys.secretKey, ByteArrayInputStream(bad), ByteArrayOutputStream()) }
        }
        assertRejected { PqSeal.open(keys.secretKey, ByteArrayInputStream(sealed.copyOf(100)), ByteArrayOutputStream()) } // truncated
        // two seals of the same data differ (fresh KEM randomness + nonce prefix)
        val again = ByteArrayOutputStream().also { PqSeal.seal(keys.publicKey, ByteArrayInputStream(p), it) }.toByteArray()
        assertFalse(sealed.contentEquals(again))
    }

    @Test fun pqPublicKeyTextRoundTrip() {
        val k = PqSeal.generate()
        assertArrayEquals(k.publicKey, PqSeal.decodePublic(PqSeal.encodePublic(k.publicKey)))
        assertArrayEquals(k.publicKey, PqSeal.decodePublic("  " + PqSeal.encodePublic(k.publicKey).chunked(60).joinToString("\n") + " "))
        assertNull(PqSeal.decodePublic("PQK1:AAAA"))
        assertNull(PqSeal.decodePublic("hello"))
        assertNotNull(PqSeal.fingerprint(k.publicKey))
    }

    // ---------------------------------------------------------------- firewall decision
    @Test fun firewallBlocksExactlyTheListedUids() {
        Firewall.setUidsForTest(intArrayOf(10250, 10111, 10999))
        assertTrue(Firewall.isBlocked(10111)); assertTrue(Firewall.isBlocked(10250)); assertTrue(Firewall.isBlocked(10999))
        assertFalse(Firewall.isBlocked(10112)); assertFalse(Firewall.isBlocked(0)); assertFalse(Firewall.isBlocked(-1)) // unknown owner is never "blocked"
        assertTrue(Firewall.active)
        Firewall.setUidsForTest(IntArray(0))
        assertFalse(Firewall.isBlocked(10111)); assertFalse(Firewall.active); assertFalse(Firewall.shouldDropIcmp())
    }
}
