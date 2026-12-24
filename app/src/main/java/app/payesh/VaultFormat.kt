package app.payesh

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Seals a small secret (a data key) under a key that never leaves secure hardware on the phone. Tests use [SoftKeyWrapper]. */
interface KeyWrapper {
    fun wrap(plain: ByteArray): ByteArray
    /** Throws [AeadException] when the key is gone or the data was altered. */
    fun unwrap(wrapped: ByteArray): ByteArray
}

class SoftKeyWrapper(private val key: ByteArray) : KeyWrapper {
    private val rnd = SecureRandom()
    override fun wrap(plain: ByteArray): ByteArray {
        val iv = ByteArray(12).also { rnd.nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        return iv + c.doFinal(plain)
    }

    override fun unwrap(wrapped: ByteArray): ByteArray = try {
        require(wrapped.size > 28)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, wrapped, 0, 12))
        c.doFinal(wrapped, 12, wrapped.size - 12)
    } catch (e: GeneralSecurityException) {
        throw AeadException("key unwrap failed")
    } catch (e: IllegalArgumentException) {
        throw AeadException("key unwrap failed")
    }
}

/**
 * Quarantine blob ("QV01"): a random 256-bit data key per item, wrapped by [KeyWrapper], then the content as chunked AES-256-GCM.
 * Header = "QV01" ver(1) wrappedLen(2) wrapped nonce(4); the header is the AAD of every chunk. Deleting the file destroys the wrapped key too.
 */
object VaultFormat {
    private val MAGIC = byteArrayOf('Q'.code.toByte(), 'V'.code.toByte(), '0'.code.toByte(), '1'.code.toByte())
    private val rnd = SecureRandom()

    /** Returns a stream; everything written to it is encrypted into [out]. Close it to finish. */
    fun blobWriter(wrapper: KeyWrapper, out: OutputStream): AeadOutputStream {
        val dk = ByteArray(Aead.KEY_LEN).also { rnd.nextBytes(it) }
        val wrapped = wrapper.wrap(dk)
        val prefix = ByteArray(Aead.PREFIX_LEN).also { rnd.nextBytes(it) }
        val h = ByteArrayOutputStream()
        h.write(MAGIC); h.write(1)
        h.write(wrapped.size ushr 8); h.write(wrapped.size)
        h.write(wrapped); h.write(prefix)
        val header = h.toByteArray()
        out.write(header)
        return AeadOutputStream(dk, prefix, header, out)
    }

    fun readBlob(wrapper: KeyWrapper, input: InputStream, out: OutputStream): Long {
        val d = DataInputStream(input)
        val fixed = ByteArray(7)
        try { d.readFully(fixed) } catch (e: IOException) { throw AeadException("not a quarantine file") }
        if (!fixed.copyOfRange(0, 4).contentEquals(MAGIC) || fixed[4].toInt() != 1) throw AeadException("not a quarantine file")
        val wl = ((fixed[5].toInt() and 255) shl 8) or (fixed[6].toInt() and 255)
        if (wl < 29 || wl > 512) throw AeadException("bad header")
        val rest = ByteArray(wl + Aead.PREFIX_LEN)
        try { d.readFully(rest) } catch (e: IOException) { throw AeadException("truncated header") }
        val header = fixed + rest
        val dk = wrapper.unwrap(rest.copyOfRange(0, wl))
        return try {
            Aead.decrypt(dk, rest.copyOfRange(wl, wl + Aead.PREFIX_LEN), header, d, out)
        } finally {
            java.util.Arrays.fill(dk, 0)
        }
    }
}

class ContainerEntry(val path: String, val size: Long, val open: () -> InputStream)

/**
 * Plain container for one or many files ("PQAR"; it only ever exists inside an encrypted blob or sealed file):
 * "PQAR" ver(1) { 1, pathLen(2), path(utf8), size(8), data }* 0.
 * Paths are relative, '/'-separated; anything that could escape the destination folder is rejected on write AND on read.
 */
object Container {
    private val MAGIC = byteArrayOf('P'.code.toByte(), 'Q'.code.toByte(), 'A'.code.toByte(), 'R'.code.toByte())
    const val MAX_ENTRIES = 50_000
    const val MAX_PATH = 1024

    fun safePath(p: String): String? {
        if (p.isEmpty() || p.length > MAX_PATH || p.indexOf('\u0000') >= 0 || p.indexOf('\\') >= 0 || p.startsWith("/")) return null
        val parts = p.split('/')
        if (parts.any { it.isEmpty() || it == "." || it == ".." }) return null
        return parts.joinToString("/")
    }

    /** Returns the number of data bytes. Throws if a file changes size while it is being read (the caller then keeps the original). */
    fun write(entries: List<ContainerEntry>, out: OutputStream): Long {
        val d = DataOutputStream(out)
        d.write(MAGIC); d.writeByte(1)
        var total = 0L
        val buf = ByteArray(64 * 1024)
        for (e in entries) {
            val p = safePath(e.path) ?: throw IOException("unsafe path: ${e.path}")
            val pb = p.toByteArray(Charsets.UTF_8)
            d.writeByte(1); d.writeShort(pb.size); d.write(pb); d.writeLong(e.size)
            var left = e.size
            e.open().use { ins ->
                while (left > 0) {
                    val r = ins.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
                    if (r < 0) throw IOException("file became shorter while reading: ${e.path}")
                    d.write(buf, 0, r)
                    left -= r
                }
                if (ins.read() >= 0) throw IOException("file became longer while reading: ${e.path}")
            }
            total += e.size
        }
        d.writeByte(0)
        d.flush()
        return total
    }

    interface Sink {
        /** Called once per file; the container then writes exactly [size] bytes and closes the stream. */
        fun file(path: String, size: Long): OutputStream
    }

    /** Returns (number of files, data bytes). Throws IOException on any malformed or unsafe content. */
    fun read(input: InputStream, sink: Sink): Pair<Int, Long> {
        val d = DataInputStream(input)
        val m = ByteArray(4)
        d.readFully(m)
        if (!m.contentEquals(MAGIC) || d.readUnsignedByte() != 1) throw IOException("not a container")
        var n = 0
        var total = 0L
        val buf = ByteArray(64 * 1024)
        while (true) {
            val t = d.readUnsignedByte()
            if (t == 0) break
            if (t != 1) throw IOException("bad entry")
            if (++n > MAX_ENTRIES) throw IOException("too many files")
            val pb = ByteArray(d.readUnsignedShort())
            d.readFully(pb)
            val path = safePath(String(pb, Charsets.UTF_8)) ?: throw IOException("unsafe path in container")
            var left = d.readLong()
            if (left < 0) throw IOException("bad size")
            val size = left
            sink.file(path, size).use { o ->
                while (left > 0) {
                    val r = d.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
                    if (r < 0) throw IOException("truncated container")
                    o.write(buf, 0, r)
                    left -= r
                }
            }
            total += size
        }
        return n to total
    }
}
