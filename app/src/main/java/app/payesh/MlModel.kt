package app.payesh

import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.exp

/**
 * On-device malware classifier (small MLP). The file format ("PMLM") is documented in ml/pmlm.py: plain numbers and strings,
 * no serialized objects, nothing executable. Dimensions are validated against the file size before any array is allocated.
 *
 * Input = [DEX token bits, manifest token bits, standardized numeric features]; output = probability that the APK is malware.
 */
class MlModel(
    val modelVersion: Long, val vocabHash: String, val threshold: Float,
    val dex: List<String>, val man: List<String>,
    private val mean: FloatArray, private val std: FloatArray,
    private val h1: Int, private val h2: Int,
    private val w1: FloatArray, private val b1: FloatArray, private val w2: FloatArray, private val b2: FloatArray,
    private val w3: FloatArray, private val b3: Float, val info: String
) {
    val numCount get() = mean.size

    /** [dexHit]/[manHit] index into [dex]/[man]; [num] are the raw numeric features (standardized here). */
    fun predict(dexHit: BooleanArray, manHit: BooleanArray, num: FloatArray): Float {
        val nd = dex.size
        val nm = man.size
        val a = FloatArray(h1)
        System.arraycopy(b1, 0, a, 0, h1)
        for (i in 0 until nd) if (dexHit[i]) addRow(a, i)
        for (i in 0 until nm) if (manHit[i]) addRow(a, nd + i)
        for (j in 0 until mean.size) {
            val x = (num[j] - mean[j]) / (std[j] + 1e-6f)
            if (x != 0f) addRow(a, nd + nm + j, x)
        }
        for (k in 0 until h1) if (a[k] < 0f) a[k] = 0f
        var z = b3
        for (j in 0 until h2) {
            var s = b2[j]
            for (k in 0 until h1) s += a[k] * w2[k * h2 + j]
            if (s > 0f) z += s * w3[j]
        }
        return (1.0 / (1.0 + exp(-z.toDouble().coerceIn(-30.0, 30.0)))).toFloat()
    }

    private fun addRow(a: FloatArray, row: Int, scale: Float = 1f) {
        val o = row * h1
        for (k in 0 until h1) a[k] += w1[o + k] * scale
    }

    companion object {
        private const val MAX_DIM = 30_000
        private const val MAX_HID = 4096

        /** null when the bytes are not a valid model (never throws). */
        fun parse(bytes: ByteArray): MlModel? = try { parseOrThrow(bytes) } catch (_: Exception) { null }

        private fun parseOrThrow(bytes: ByteArray): MlModel {
            val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            require(bytes.size > 40 && bytes[0] == 'P'.code.toByte() && bytes[1] == 'M'.code.toByte() && bytes[2] == 'L'.code.toByte() && bytes[3] == 'M'.code.toByte())
            b.position(4)
            require(b.int == 1)
            val mv = b.int.toLong() and 0xffffffffL
            val vh = str(b)
            val thr = b.float
            val nd = b.int; val nm = b.int; val nn = b.int; val h1 = b.int; val h2 = b.int
            require(nd in 0..MAX_DIM && nm in 0..MAX_DIM && nn in 0..256 && h1 in 1..MAX_HID && h2 in 1..MAX_HID)
            val din = nd + nm + nn
            require(din in 1..MAX_DIM)
            val dex = ArrayList<String>(nd); repeat(nd) { dex.add(str(b)) }
            val man = ArrayList<String>(nm); repeat(nm) { man.add(str(b)) }
            // the numbers that follow must fit in what is left of the file
            val need = 4L * (2L * nn + din.toLong() * h1 + h1 + h1.toLong() * h2 + h2 + h2 + 1) + 4
            require(need <= b.remaining())
            fun arr(n: Int) = FloatArray(n).also { b.asFloatBuffer().get(it); b.position(b.position() + 4 * n) }
            val mean = arr(nn); val std = arr(nn)
            val w1 = arr(din * h1); val b1 = arr(h1); val w2 = arr(h1 * h2); val b2 = arr(h2); val w3 = arr(h2); val b3 = arr(1)[0]
            val il = b.int
            require(il >= 0 && il == b.remaining())
            val info = String(bytes, b.position(), il, Charsets.UTF_8)
            for (v in w1) require(v.isFinite())
            require(thr in 0f..1f)
            return MlModel(mv, vh, thr, dex, man, mean, std, h1, h2, w1, b1, w2, b2, w3, b3, info)
        }

        private fun str(b: ByteBuffer): String {
            val n = b.short.toInt() and 0xffff
            require(n <= b.remaining())
            val s = String(b.array(), b.position(), n, Charsets.UTF_8)
            b.position(b.position() + n)
            return s
        }
    }
}
