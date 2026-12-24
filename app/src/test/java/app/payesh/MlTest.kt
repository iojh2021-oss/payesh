package app.payesh

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** The golden files are produced by `python3 ml/test_ml.py --golden app/src/test/resources`; they pin Kotlin to the Python training code. */
class MlTest {
    private fun res(n: String): ByteArray = javaClass.classLoader!!.getResourceAsStream(n)!!.readBytes()
    private fun idx(s: String?): List<Int> = if (s.isNullOrEmpty()) emptyList() else s.split(',').map { it.toInt() }
    private fun fl(s: String): List<Float> = s.split(',').map { it.toFloat() }

    private fun lines(): List<Map<String, String>> = String(res("golden.txt")).lines().filter { it.startsWith("case ") || it.startsWith("apk ") }.map { ln ->
        val m = HashMap<String, String>()
        m["kind"] = ln.substringBefore(' ')
        for (part in ln.substringAfter(' ').split(' ')) m[part.substringBefore('=')] = part.substringAfter('=', "")
        m
    }

    private fun model(): MlModel = MlModel.parse(res("golden.pmlm")) ?: throw AssertionError("golden model does not parse")

    @Test fun predictionsMatchPython() {
        val m = model()
        val cases = lines().filter { it["kind"] == "case" }
        assertTrue(cases.isNotEmpty())
        for (c in cases) {
            val d = BooleanArray(m.dex.size).also { a -> idx(c["dex"]).forEach { a[it] = true } }
            val n = BooleanArray(m.man.size).also { a -> idx(c["man"]).forEach { a[it] = true } }
            val p = m.predict(d, n, fl(c["num"]!!).toFloatArray())
            assertEquals(c["p"]!!.toFloat(), p, 1e-4f)
        }
    }

    @Test fun featuresMatchPython() {
        val m = model()
        val exp = lines().first { it["kind"] == "apk" }
        val tmp = File.createTempFile("golden", ".zip")
        try {
            tmp.writeBytes(res("golden-apk.zip"))
            val v = MlFeatures.extract(m, tmp, useNative = false)
            assertNotNull(v)
            v!!
            assertEquals(idx(exp["dex"]), v.dexHit.indices.filter { v.dexHit[it] })
            assertEquals(idx(exp["man"]), v.manHit.indices.filter { v.manHit[it] })
            val en = fl(exp["num"]!!)
            for (i in en.indices) assertEquals("numeric feature $i", en[i], v.num[i], 1e-5f)
        } finally { tmp.delete() }
    }

    @Test fun corruptModelsAreRejectedNotCrashed() {
        val good = res("golden.pmlm")
        assertNotNull(MlModel.parse(good))
        assertNull(MlModel.parse(ByteArray(0)))
        assertNull(MlModel.parse(good.copyOf(good.size - 1)))             // truncated
        assertNull(MlModel.parse(good + byteArrayOf(1)))                  // trailing byte
        assertNull(MlModel.parse(good.copyOf().also { it[0] = 'X'.code.toByte() }))
        val rnd = java.util.Random(1)
        repeat(300) {
            val b = good.copyOf()
            repeat(1 + rnd.nextInt(8)) { b[rnd.nextInt(60)] = rnd.nextInt(256).toByte() }  // damage the header
            MlModel.parse(b)                                                // must simply return or null, never throw / allocate huge arrays
        }
        repeat(200) { MlModel.parse(ByteArray(rnd.nextInt(2000)).also { rnd.nextBytes(it) }) }
    }

    @Test fun packBitsMatchesPythonHexFormat() {
        assertEquals("0", MlFeatures.packBits(BooleanArray(5)))
        assertEquals("5", MlFeatures.packBits(booleanArrayOf(true, false, true)))
        assertEquals("100", MlFeatures.packBits(BooleanArray(9).also { it[8] = true }))
        assertEquals("1f", MlFeatures.packBits(BooleanArray(8).also { for (i in 0..4) it[i] = true }))
    }

    @Test fun numericFeaturesFollowTheZipDirectory() {
        val n = MlFeatures.numeric(1000, listOf("classes.dex" to 500L, "classes2.dex" to 100L, "lib/arm64-v8a/a.so" to 5L, "assets/x.jar" to 9L,
            "META-INF/CERT.RSA" to 3L, "AndroidManifest.xml" to 7L))
        assertEquals(8, n.size)
        assertEquals(2f / 8f, n[2], 1e-6f)   // two dex files
        assertEquals(1f, n[3], 0f)           // has .so
        assertEquals(1f, n[5], 0f)           // embedded .jar
        assertEquals(1f, n[6], 0f)           // v1 signature
    }
}
