package app.payesh

import java.io.File
import java.util.zip.ZipFile
import kotlin.math.ln1p
import kotlin.math.min

/**
 * APK -> feature vector. Mirrors ml/features.py exactly (the training side); the unit test compares both on a golden APK.
 *   DEX bits     : token occurs, case-insensitive ASCII, in the bytes of any top-level classes*.dex
 *   manifest bits: token occurs (UTF-8 or UTF-16LE) in AndroidManifest.xml
 *   numeric      : derived from the ZIP directory and the file size
 * The APK is only read as bytes; nothing is executed.
 */
class MlVector(val dexHit: BooleanArray, val manHit: BooleanArray, val num: FloatArray)

object MlFeatures {
    private val dexRe = Regex("^classes\\d*\\.dex$")
    private const val MAX_ENTRY = 80_000_000L

    fun extract(model: MlModel, apk: File, useNative: Boolean = NativeEngine.ok): MlVector? = try {
        ZipFile(apk).use { z ->
            val names = ArrayList<Pair<String, Long>>()
            val en = z.entries()
            while (en.hasMoreElements()) { val e = en.nextElement(); names.add(e.name to e.size) }
            val manifest = z.getEntry("AndroidManifest.xml")
            if (manifest == null) null else {
                val manHit = BooleanArray(model.man.size)
                if (manifest.size in 0..MAX_ENTRY) {
                    val mb = z.getInputStream(manifest).use { it.readBytes() }
                    matchManifest(model.man, mb, manHit)
                }
                val dexHit = BooleanArray(model.dex.size)
                var h = 0L
                if (useNative) h = NativeEngine.scannerCreate(model.dex.toTypedArray())
                try {
                    val en2 = z.entries()
                    while (en2.hasMoreElements()) {
                        val e = en2.nextElement()
                        if (!dexRe.matches(e.name) || e.size > MAX_ENTRY) continue
                        if (h != 0L) {
                            z.getInputStream(e).use { ins ->
                                val buf = ByteArray(64 * 1024)
                                var total = 0L
                                while (total < MAX_ENTRY) {
                                    val r = ins.read(buf)
                                    if (r < 0) break
                                    NativeEngine.scannerFeed(h, buf, r)
                                    total += r
                                }
                            }
                        } else {
                            matchPlain(model.dex, z.getInputStream(e).use { it.readBytes() }, dexHit)
                        }
                    }
                    if (h != 0L) for (i in NativeEngine.scannerMatches(h)) if (i in dexHit.indices) dexHit[i] = true
                } finally {
                    if (h != 0L) NativeEngine.scannerFree(h)
                }
                MlVector(dexHit, manHit, numeric(apk.length(), names))
            }
        }
    } catch (_: Exception) { null }

    /** Bit i -> value 1 shl i, written as lowercase hex without leading zeros ("0" when empty): the format of ml/features.pack_bits. */
    fun packBits(bits: BooleanArray): String {
        var n = java.math.BigInteger.ZERO
        for (i in bits.indices) if (bits[i]) n = n.setBit(i)
        return n.toString(16)
    }

    fun numeric(apkBytes: Long, entries: List<Pair<String, Long>>): FloatArray {
        var nDex = 0; var dexBytes = 0L; var so = 0; var embedded = 0; var v1 = 0
        for ((name, size) in entries) {
            val low = name.lowercase()
            if (dexRe.matches(name)) { nDex++; dexBytes += maxOf(size, 0L) }
            else if (low.endsWith(".dex") || low.endsWith(".jar") || low.endsWith(".apk")) embedded = 1
            if (name.startsWith("lib/") && low.endsWith(".so")) so++
            if (name.startsWith("META-INF/") && (low.endsWith(".rsa") || low.endsWith(".dsa") || low.endsWith(".ec"))) v1 = 1
        }
        return floatArrayOf(
            (ln1p(apkBytes.toDouble()) / 20.0).toFloat(),
            (ln1p(entries.size.toDouble()) / 10.0).toFloat(),
            (min(nDex, 8) / 8.0).toFloat(),
            if (so > 0) 1f else 0f,
            (ln1p(so.toDouble()) / 6.0).toFloat(),
            embedded.toFloat(),
            v1.toFloat(),
            (ln1p(dexBytes.toDouble()) / 20.0).toFloat()
        )
    }

    private fun lowerAscii(b: ByteArray): ByteArray {
        val o = b.copyOf()
        for (i in o.indices) { val c = o[i].toInt(); if (c in 65..90) o[i] = (c + 32).toByte() }
        return o
    }

    private fun contains(hay: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty() || needle.size > hay.size) return false
        val first = needle[0]
        var i = 0
        val last = hay.size - needle.size
        outer@ while (i <= last) {
            if (hay[i] != first) { i++; continue }
            for (j in 1 until needle.size) if (hay[i + j] != needle[j]) { i++; continue@outer }
            return true
        }
        return false
    }

    /** Manifest tokens are matched as UTF-8 and as UTF-16LE (binary XML string pools use either). */
    fun matchManifest(tokens: List<String>, data: ByteArray, hit: BooleanArray) {
        val low = lowerAscii(data)
        for (i in tokens.indices) {
            val t = tokens[i].lowercase(java.util.Locale.ROOT)
            hit[i] = contains(low, t.toByteArray(Charsets.UTF_8)) || contains(low, t.toByteArray(Charsets.UTF_16LE))
        }
    }

    /** Plain (slow) matcher used when the native scanner is unavailable and in unit tests. */
    fun matchPlain(tokens: List<String>, data: ByteArray, hit: BooleanArray) {
        val low = lowerAscii(data)
        for (i in tokens.indices) if (!hit[i]) hit[i] = contains(low, lowerAsciiString(tokens[i]).toByteArray(Charsets.UTF_8))
    }

    /** Lowercases ASCII letters only, like the native scanner and Python's bytes.lower(). */
    private fun lowerAsciiString(s: String): String {
        val sb = StringBuilder(s.length)
        for (c in s) sb.append(if (c in 'A'..'Z') c + 32 else c)
        return sb.toString()
    }
}
