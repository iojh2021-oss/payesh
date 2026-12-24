package app.payesh

import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Post-quantum "sealed box" for files that LEAVE the phone: hybrid ML-KEM-768 (FIPS 203) + X25519, then AES-256-GCM.
 *
 * Why hybrid: confidentiality then holds if EITHER ML-KEM or X25519 holds (a future quantum computer breaks X25519, a flaw found in
 * ML-KEM would not break X25519). Why only for export: files kept on the phone are protected by AES-256-GCM under an Android Keystore
 * key; a KEM only matters when a key has to travel to someone else ("harvest now, decrypt later").
 *
 * The two shared secrets are combined as recommended by NIST SP 800-227 (a KDF over the secrets alone is not enough):
 *   key = SHA3-256( label | ss_mlkem | ss_x25519 | ct_mlkem | epk_x25519 | pk_mlkem | pk_x25519 )   (each field length-prefixed)
 * File: "PQS1" ver(1) keyId(8) epk(32) kemCiphertext(1088) noncePrefix(4) | chunked AES-256-GCM; the 1137-byte header is the AAD.
 * ML-KEM is reached by reflection (like MlDsa): a missing or different Bouncy Castle build cannot crash the app, it reports why.
 */
object PqSeal {
    private const val P = "org.bouncycastle.pqc.crypto.mlkem."
    private const val LABEL = "payesh-pqseal-v1"
    const val KEM_PK = 1184
    const val KEM_CT = 1088
    private const val X_LEN = 32
    private const val HEADER = 4 + 1 + 8 + X_LEN + KEM_CT + Aead.PREFIX_LEN
    private val MAGIC = byteArrayOf('P'.code.toByte(), 'Q'.code.toByte(), 'S'.code.toByte(), '1'.code.toByte())
    private val rnd = SecureRandom()

    @Volatile var lastError = ""

    /** Public bundle = ML-KEM-768 encapsulation key (1184) || X25519 public key (32). Secret bundle also carries the public bundle. */
    class Keys(val publicKey: ByteArray, val secretKey: ByteArray)

    fun available(): Boolean = try {
        Class.forName(P + "MLKEMGenerator"); true
    } catch (_: Throwable) {
        lastError = "ML-KEM در این نسخهٔ Bouncy Castle نیست"; false
    }

    fun generate(): Keys {
        val (pkM, skM) = MlKem.generate()
        require(pkM.size == KEM_PK) { "unexpected ML-KEM public key size ${pkM.size}" }
        val x = X25519PrivateKeyParameters(rnd)
        val pub = pkM + x.generatePublicKey().encoded
        val sec = ByteBuffer.allocate(2 + skM.size + X_LEN + pub.size).putShort(skM.size.toShort()).put(skM).put(x.encoded).put(pub).array()
        return Keys(pub, sec)
    }

    fun keyId(publicBundle: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(publicBundle).copyOf(8)

    fun fingerprint(publicBundle: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(publicBundle).take(10).joinToString("") { "%02x".format(it) }.chunked(4).joinToString("-")

    fun encodePublic(publicBundle: ByteArray): String = "PQK1:" + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(publicBundle)

    fun decodePublic(text: String): ByteArray? = try {
        val t = text.trim().replace("\\s".toRegex(), "")
        if (!t.startsWith("PQK1:")) null
        else java.util.Base64.getUrlDecoder().decode(t.substring(5)).takeIf { it.size == KEM_PK + X_LEN }
    } catch (_: Exception) { null }

    private fun combine(vararg parts: ByteArray): ByteArray {
        val d = SHA3Digest(256)
        val l = LABEL.toByteArray(Charsets.US_ASCII)
        d.update(l, 0, l.size)
        for (p in parts) {
            d.update((p.size ushr 8).toByte()); d.update(p.size.toByte())
            d.update(p, 0, p.size)
        }
        return ByteArray(32).also { d.doFinal(it, 0) }
    }

    /** Writes the header, returns a stream that encrypts everything written to it for [recipientPublic]. Close it to finish. */
    fun sealer(recipientPublic: ByteArray, out: OutputStream): AeadOutputStream {
        require(recipientPublic.size == KEM_PK + X_LEN) { "bad recipient key" }
        val pkM = recipientPublic.copyOfRange(0, KEM_PK)
        val pkX = recipientPublic.copyOfRange(KEM_PK, KEM_PK + X_LEN)
        val (ct, ssM) = MlKem.encapsulate(pkM)
        require(ct.size == KEM_CT) { "unexpected ML-KEM ciphertext size ${ct.size}" }
        val eph = X25519PrivateKeyParameters(rnd)
        val epk = eph.generatePublicKey().encoded
        val ssX = ByteArray(X_LEN)
        eph.generateSecret(X25519PublicKeyParameters(pkX, 0), ssX, 0)
        val key = combine(ssM, ssX, ct, epk, pkM, pkX)
        val prefix = ByteArray(Aead.PREFIX_LEN).also { rnd.nextBytes(it) }
        val h = ByteArrayOutputStream(HEADER)
        h.write(MAGIC); h.write(1); h.write(keyId(recipientPublic)); h.write(epk); h.write(ct); h.write(prefix)
        val header = h.toByteArray()
        out.write(header)
        return AeadOutputStream(key, prefix, header, out)
    }

    fun seal(recipientPublic: ByteArray, input: InputStream, out: OutputStream): Long {
        val s = sealer(recipientPublic, out)
        input.copyTo(s)
        s.close()
        return s.total
    }

    /** Throws [AeadException] for a wrong key, a damaged or foreign file. Plaintext of earlier chunks may already be in [out] then: use a temp destination. */
    fun open(secret: ByteArray, input: InputStream, out: OutputStream): Long {
        val header = ByteArray(HEADER)
        var got = 0
        while (got < HEADER) { val r = input.read(header, got, HEADER - got); if (r < 0) break; got += r }
        if (got < HEADER || !header.copyOfRange(0, 4).contentEquals(MAGIC) || header[4].toInt() != 1) throw AeadException("not a Payesh PQ-sealed file")
        val b = ByteBuffer.wrap(secret)
        val skLen = b.short.toInt() and 0xffff
        if (skLen <= 0 || secret.size != 2 + skLen + X_LEN + KEM_PK + X_LEN) throw AeadException("bad secret key")
        val skM = ByteArray(skLen).also { b.get(it) }
        val skX = ByteArray(X_LEN).also { b.get(it) }
        val pub = ByteArray(KEM_PK + X_LEN).also { b.get(it) }
        if (!header.copyOfRange(5, 13).contentEquals(keyId(pub))) throw AeadException("this file was sealed for a different key")
        val epk = header.copyOfRange(13, 13 + X_LEN)
        val ct = header.copyOfRange(13 + X_LEN, 13 + X_LEN + KEM_CT)
        val prefix = header.copyOfRange(HEADER - Aead.PREFIX_LEN, HEADER)
        val ssM = try { MlKem.decapsulate(skM, ct) } catch (e: Exception) { throw AeadException("ML-KEM decapsulation failed") }
        val ssX = ByteArray(X_LEN)
        X25519PrivateKeyParameters(skX, 0).generateSecret(X25519PublicKeyParameters(epk, 0), ssX, 0)
        val key = combine(ssM, ssX, ct, epk, pub.copyOfRange(0, KEM_PK), pub.copyOfRange(KEM_PK, KEM_PK + X_LEN))
        return Aead.decrypt(key, prefix, header, input, out)
    }

    /** Reflection wrapper around Bouncy Castle's low-level ML-KEM-768. */
    private object MlKem {
        private fun cls(n: String) = Class.forName(P + n)
        private val params: Any by lazy { cls("MLKEMParameters").getField("ml_kem_768").get(null)!! }

        private fun encoded(k: Any): ByteArray = k.javaClass.getMethod("getEncoded").invoke(k) as ByteArray

        fun generate(): Pair<ByteArray, ByteArray> {
            val gp = cls("MLKEMKeyGenerationParameters").getConstructor(SecureRandom::class.java, cls("MLKEMParameters")).newInstance(rnd, params)
            val gen = cls("MLKEMKeyPairGenerator").getDeclaredConstructor().newInstance()
            gen.javaClass.getMethod("init", Class.forName("org.bouncycastle.crypto.KeyGenerationParameters")).invoke(gen, gp)
            val kp = gen.javaClass.getMethod("generateKeyPair").invoke(gen)!!
            val pub = kp.javaClass.getMethod("getPublic").invoke(kp)!!
            val prv = kp.javaClass.getMethod("getPrivate").invoke(kp)!!
            return encoded(pub) to encoded(prv)
        }

        private fun publicKey(bytes: ByteArray): Any {
            val c = cls("MLKEMPublicKeyParameters")
            return try {
                c.getConstructor(cls("MLKEMParameters"), ByteArray::class.java).newInstance(params, bytes)
            } catch (_: NoSuchMethodException) {
                // older shape: (params, t, rho) with ek = t || rho and rho = the last 32 bytes
                c.getConstructor(cls("MLKEMParameters"), ByteArray::class.java, ByteArray::class.java)
                    .newInstance(params, bytes.copyOfRange(0, bytes.size - 32), bytes.copyOfRange(bytes.size - 32, bytes.size))
            }
        }

        /** (ciphertext, shared secret) */
        fun encapsulate(pk: ByteArray): Pair<ByteArray, ByteArray> {
            val pub = publicKey(pk)
            val g = cls("MLKEMGenerator").getConstructor(SecureRandom::class.java).newInstance(rnd)
            val m = g.javaClass.getMethod("generateEncapsulated", Class.forName("org.bouncycastle.crypto.params.AsymmetricKeyParameter"))
            val se = m.invoke(g, pub)!!
            val iface = Class.forName("org.bouncycastle.crypto.SecretWithEncapsulation")
            val ss = iface.getMethod("getSecret").invoke(se) as ByteArray
            val ct = iface.getMethod("getEncapsulation").invoke(se) as ByteArray
            return ct to ss
        }

        fun decapsulate(sk: ByteArray, ct: ByteArray): ByteArray {
            val prv = cls("MLKEMPrivateKeyParameters").getConstructor(cls("MLKEMParameters"), ByteArray::class.java).newInstance(params, sk)
            val ex = cls("MLKEMExtractor").getConstructor(cls("MLKEMPrivateKeyParameters")).newInstance(prv)
            return ex.javaClass.getMethod("extractSecret", ByteArray::class.java).invoke(ex, ct) as ByteArray
        }
    }
}
