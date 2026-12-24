package app.payesh

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class AeadException(msg: String) : IOException(msg)

/**
 * Chunked AES-256-GCM for files of any size (64 KiB per chunk, constant memory).
 *
 * Every chunk is authenticated together with: the caller's header (AAD), its position in the stream and a "last chunk" flag.
 * Reordering, dropping, duplicating, truncating or appending chunks therefore fails authentication.
 * Wire format of one chunk: u32 big-endian (ciphertext length, top bit = last chunk) followed by ciphertext + 16-byte tag.
 * Nonce = 4-byte random prefix (chosen once per stream, stored in the caller's header) || 8-byte chunk counter.
 * Decryption only releases a chunk's plaintext after its tag has been verified; a failure in a later chunk still leaves the earlier
 * (authentic) chunks in the output, so callers must write to a temporary destination and discard it on AeadException.
 */
object Aead {
    const val CHUNK = 64 * 1024
    const val TAG = 16
    const val KEY_LEN = 32
    const val PREFIX_LEN = 4

    internal fun cipher(mode: Int, key: ByteArray, prefix: ByteArray, counter: Long, aad: ByteArray, last: Boolean): Cipher {
        require(key.size == KEY_LEN) { "key must be 32 bytes" }
        require(prefix.size == PREFIX_LEN) { "nonce prefix must be 4 bytes" }
        val nonce = ByteArray(12)
        System.arraycopy(prefix, 0, nonce, 0, PREFIX_LEN)
        val ctr = ByteArray(8)
        for (i in 0 until 8) ctr[i] = (counter ushr (56 - 8 * i)).toByte()
        System.arraycopy(ctr, 0, nonce, 4, 8)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        c.updateAAD(aad)
        c.updateAAD(ctr)
        c.updateAAD(byteArrayOf(if (last) 1 else 0))
        return c
    }

    private fun readUpTo(input: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n)
        var got = 0
        while (got < n) {
            val r = input.read(buf, got, n - got)
            if (r < 0) break
            got += r
        }
        return if (got == n) buf else buf.copyOf(got)
    }

    fun encrypt(key: ByteArray, prefix: ByteArray, aad: ByteArray, input: InputStream, out: OutputStream): Long {
        val s = AeadOutputStream(key, prefix, aad, out)
        input.copyTo(s)
        s.close()
        return s.total
    }

    /** Throws [AeadException] if anything is wrong. Returns the number of plaintext bytes written. */
    fun decrypt(key: ByteArray, prefix: ByteArray, aad: ByteArray, input: InputStream, out: OutputStream): Long {
        var counter = 0L
        var total = 0L
        while (true) {
            val h = readUpTo(input, 4)
            if (h.size < 4) throw AeadException("truncated stream")
            val v = ((h[0].toInt() and 255) shl 24) or ((h[1].toInt() and 255) shl 16) or ((h[2].toInt() and 255) shl 8) or (h[3].toInt() and 255)
            val last = v < 0
            val len = v and Int.MAX_VALUE
            if (len < TAG || len > CHUNK + TAG) throw AeadException("bad chunk size")
            val ct = readUpTo(input, len)
            if (ct.size != len) throw AeadException("truncated chunk")
            val pt = try {
                cipher(Cipher.DECRYPT_MODE, key, prefix, counter, aad, last).doFinal(ct)
            } catch (e: GeneralSecurityException) {
                throw AeadException("authentication failed")
            }
            if (!last && pt.size != CHUNK) throw AeadException("short chunk in the middle of the stream")
            out.write(pt)
            total += pt.size
            counter++
            if (last) {
                if (input.read() >= 0) throw AeadException("data after the last chunk")
                return total
            }
        }
    }
}

/** Encrypts everything written to it; [close] writes the final chunk (an empty stream still produces one authenticated chunk) and closes [out]. */
class AeadOutputStream(private val key: ByteArray, private val prefix: ByteArray, private val aad: ByteArray, private val out: OutputStream) : OutputStream() {
    private val buf = ByteArray(Aead.CHUNK)
    private var n = 0
    private var counter = 0L
    private var closed = false
    var total = 0L
        private set

    override fun write(b: Int) {
        write(byteArrayOf(b.toByte()), 0, 1)
    }

    override fun write(b: ByteArray, off: Int, len: Int) {
        check(!closed) { "stream closed" }
        var o = off
        var l = len
        while (l > 0) {
            if (n == buf.size) emit(false) // a full chunk is held back until we know more data follows, so the real last chunk can be flagged
            val k = minOf(l, buf.size - n)
            System.arraycopy(b, o, buf, n, k)
            n += k; o += k; l -= k
        }
    }

    private fun emit(last: Boolean) {
        val ct = Aead.cipher(javax.crypto.Cipher.ENCRYPT_MODE, key, prefix, counter, aad, last).doFinal(buf, 0, n)
        val len = ct.size or (if (last) Int.MIN_VALUE else 0)
        out.write(byteArrayOf((len ushr 24).toByte(), (len ushr 16).toByte(), (len ushr 8).toByte(), len.toByte()))
        out.write(ct)
        total += n
        n = 0
        counter++
    }

    override fun flush() {
        out.flush()
    }

    override fun close() {
        if (closed) return
        closed = true
        try {
            emit(true)
            out.flush()
        } finally {
            java.util.Arrays.fill(buf, 0)
            out.close()
        }
    }
}
