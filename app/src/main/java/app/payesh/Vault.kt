package app.payesh

import android.content.Context
import android.net.Uri
import android.os.Environment
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.documentfile.provider.DocumentFile
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.DigestOutputStream
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Wraps data keys with an AES-256 key that lives in the Android Keystore (hardware-backed where the phone has it; not exportable). */
class AndroidKeyWrapper(private val alias: String = "payesh_vault_kek") : KeyWrapper {
    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return g.generateKey()
    }

    override fun wrap(plain: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        return c.iv + c.doFinal(plain)
    }

    override fun unwrap(wrapped: ByteArray): ByteArray = try {
        require(wrapped.size > 28)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, wrapped, 0, 12))
        c.doFinal(wrapped, 12, wrapped.size - 12)
    } catch (e: GeneralSecurityException) {
        throw AeadException("Keystore key unavailable or data altered")
    } catch (e: IllegalArgumentException) {
        throw AeadException("Keystore key unavailable or data altered")
    }
}

data class VaultItem(
    val id: String, val name: String, val kind: String, val files: Int, val bytes: Long,
    val created: Long, val sha256: String, val originalRemoved: Boolean
)

/**
 * Manual quarantine of files and folders.
 *  - Content is packed into a container, encrypted with a per-item AES-256-GCM key (wrapped by the Android Keystore) and stored in
 *    app-private storage. The encrypted copy is read back and compared before the original is deleted.
 *  - "Sealed export" (.pqv) re-encrypts an item for a public key with hybrid ML-KEM-768 + X25519 (see [PqSeal]), so it can leave the phone.
 * All functions block: call them from a background thread.
 */
object Vault {
    val items = MutableStateFlow<List<VaultItem>>(emptyList())
    val message = MutableStateFlow("")
    val busy = MutableStateFlow(false)
    private val lock = Any()
    private val wrapper: KeyWrapper by lazy { AndroidKeyWrapper() }
    private const val MAX_FILES = 20_000
    private const val MAX_BYTES = 4L * 1024 * 1024 * 1024

    private fun dir(ctx: Context) = File(ctx.applicationContext.filesDir, "quarantine").also { it.mkdirs() }
    private fun blob(ctx: Context, id: String) = File(dir(ctx), "$id.qv")
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    private fun newId() = hex(ByteArray(8).also { SecureRandom().nextBytes(it) })

    private fun say(m: String): String { message.value = m; return m }

    // ---------------------------------------------------------------- index (itself an encrypted blob)
    fun load(ctx: Context) {
        synchronized(lock) {
            val f = File(dir(ctx), "index.qvi")
            if (!f.exists()) { items.value = emptyList(); return }
            try {
                val bo = ByteArrayOutputStream()
                FileInputStream(f).use { VaultFormat.readBlob(wrapper, it, bo) }
                val arr = JSONObject(String(bo.toByteArray(), Charsets.UTF_8)).getJSONArray("items")
                items.value = (0 until arr.length()).map {
                    val o = arr.getJSONObject(it)
                    VaultItem(o.getString("id"), o.getString("name"), o.getString("kind"), o.getInt("files"), o.getLong("bytes"),
                        o.getLong("created"), o.optString("sha256"), o.optBoolean("removed", true))
                }
            } catch (e: Exception) {
                items.value = emptyList()
                say("فهرست قرنطینه خوانده نشد (کلید Keystore یا فایل تغییر کرده): " + e.javaClass.simpleName)
            }
        }
    }

    private fun save(ctx: Context, list: List<VaultItem>) {
        val arr = JSONArray()
        for (i in list) arr.put(JSONObject().put("id", i.id).put("name", i.name).put("kind", i.kind).put("files", i.files)
            .put("bytes", i.bytes).put("created", i.created).put("sha256", i.sha256).put("removed", i.originalRemoved))
        val json = JSONObject().put("v", 1).put("items", arr).toString().toByteArray(Charsets.UTF_8)
        val tmp = File(dir(ctx), "index.qvi.tmp")
        FileOutputStream(tmp).use { fo -> VaultFormat.blobWriter(wrapper, fo).use { it.write(json) } }
        if (!tmp.renameTo(File(dir(ctx), "index.qvi"))) throw IOException("cannot replace the index")
        items.value = list
    }

    // ---------------------------------------------------------------- reading what the user picked
    private class Picked(val entries: List<ContainerEntry>, val name: String, val kind: String, val doc: DocumentFile?)

    private fun treeEntries(ctx: Context, root: DocumentFile, prefix: String, out: MutableList<ContainerEntry>, total: LongArray) {
        for (c in root.listFiles()) {
            val n = c.name ?: continue
            val rel = if (prefix.isEmpty()) n else "$prefix/$n"
            if (c.isDirectory) treeEntries(ctx, c, rel, out, total)
            else if (c.isFile) {
                if (out.size >= MAX_FILES) throw IOException("بیش از $MAX_FILES فایل")
                val len = c.length()
                total[0] += len
                if (total[0] > MAX_BYTES) throw IOException("حجم کل بیش از ۴ گیگابایت است")
                val uri = c.uri
                out.add(ContainerEntry(rel, len) { ctx.contentResolver.openInputStream(uri) ?: throw IOException("cannot open $rel") })
            }
        }
    }

    private fun pickFile(ctx: Context, uri: Uri): Picked {
        val d = DocumentFile.fromSingleUri(ctx, uri) ?: throw IOException("فایل خوانده نشد")
        val name = d.name ?: "file"
        return Picked(listOf(ContainerEntry(name, d.length()) { ctx.contentResolver.openInputStream(uri) ?: throw IOException("cannot open") }), name, "file", d)
    }

    private fun pickTree(ctx: Context, uri: Uri): Picked {
        val root = DocumentFile.fromTreeUri(ctx, uri) ?: throw IOException("پوشه خوانده نشد")
        val list = ArrayList<ContainerEntry>()
        treeEntries(ctx, root, "", list, LongArray(1))
        if (list.isEmpty()) throw IOException("پوشه خالی است")
        return Picked(list, root.name ?: "folder", "folder", root)
    }

    // ---------------------------------------------------------------- quarantine
    fun quarantineFile(ctx: Context, uri: Uri): String = quarantine(ctx) { pickFile(ctx, uri) }
    fun quarantineTree(ctx: Context, uri: Uri): String = quarantine(ctx) { pickTree(ctx, uri) }

    private fun quarantine(ctx: Context, pick: () -> Picked): String {
        if (!busy.compareAndSet(false, true)) return say("عملیات دیگری در حال انجام است")
        try {
            say("در حال رمزنگاری…")
            val p = pick()
            val id = newId()
            val tmp = File(dir(ctx), "$id.qv.tmp")
            val md = MessageDigest.getInstance("SHA-256")
            var bytes = 0L
            var shaWritten = ByteArray(0)
            try {
                val dos = DigestOutputStream(VaultFormat.blobWriter(wrapper, FileOutputStream(tmp)), md)
                bytes = dos.use { Container.write(p.entries, it) }
                // read it back: if the encrypted copy cannot be decrypted to exactly what was written, the original stays untouched
                val md2 = MessageDigest.getInstance("SHA-256")
                FileInputStream(tmp).use { VaultFormat.readBlob(wrapper, it, DigestOutputStream(NullOut, md2)) }
                shaWritten = md.digest()
                if (!shaWritten.contentEquals(md2.digest())) throw IOException("بازخوانی نسخهٔ رمز‌شده با اصل یکی نبود")
            } catch (e: Exception) {
                tmp.delete()
                return say("قرنطینه انجام نشد، فایل اصلی دست‌نخورده ماند: ${e.message ?: e.javaClass.simpleName}")
            }
            val finalFile = blob(ctx, id)
            if (!tmp.renameTo(finalFile)) { tmp.delete(); return say("ذخیرهٔ فایل رمز‌شده ناموفق بود") }
            var removed = true
            try { removed = p.doc?.delete() ?: false } catch (_: Exception) { removed = false }
            val item = VaultItem(id, p.name, p.kind, p.entries.size, bytes, System.currentTimeMillis(), hex(shaWritten), removed)
            synchronized(lock) { save(ctx, items.value + item) }
            EventLog.add(ctx, "quarantine", "به قرنطینه رفت", "${p.name} (${p.entries.size} فایل، $bytes بایت)")
            return say(if (removed) "«${p.name}» رمز‌شد و از جای اصلی حذف شد" else "«${p.name}» رمز‌شد، ولی حذف فایل اصلی ناموفق بود؛ خودت پاکش کن")
        } finally {
            busy.value = false
        }
    }

    private object NullOut : OutputStream() {
        override fun write(b: Int) {}
        override fun write(b: ByteArray, off: Int, len: Int) {}
    }

    // ---------------------------------------------------------------- restore / delete
    private fun ensureDir(root: DocumentFile, parts: List<String>): DocumentFile {
        var cur = root
        for (p in parts) cur = cur.findFile(p)?.takeIf { it.isDirectory } ?: cur.createDirectory(p) ?: throw IOException("cannot create folder $p")
        return cur
    }

    /** Decrypts an item into a new sub-folder of [destTree]. Nothing is executed or opened. */
    fun restore(ctx: Context, item: VaultItem, destTree: Uri): String {
        if (!busy.compareAndSet(false, true)) return say("عملیات دیگری در حال انجام است")
        var out: DocumentFile? = null
        try {
            say("در حال بازگردانی…")
            val root = DocumentFile.fromTreeUri(ctx, destTree) ?: return say("پوشهٔ مقصد خوانده نشد")
            var name = "restored-" + item.name
            var k = 1
            while (root.findFile(name) != null) name = "restored-${item.name}-${k++}"
            val target = root.createDirectory(name) ?: return say("ساخت پوشهٔ مقصد ناموفق بود")
            out = target
            val sink = object : Container.Sink {
                override fun file(path: String, size: Long): OutputStream {
                    val parts = path.split('/')
                    val d = ensureDir(target, parts.dropLast(1))
                    val f = d.createFile("application/octet-stream", parts.last()) ?: throw IOException("cannot create ${parts.last()}")
                    return ctx.contentResolver.openOutputStream(f.uri, "w") ?: throw IOException("cannot write ${parts.last()}")
                }
            }
            val pin = java.io.PipedInputStream(Aead.CHUNK * 2)
            val pout = java.io.PipedOutputStream(pin)
            var failure: Exception? = null
            val producer = Thread {
                try { FileInputStream(blob(ctx, item.id)).use { VaultFormat.readBlob(wrapper, it, pout) } }
                catch (e: Exception) { failure = e }
                finally { try { pout.close() } catch (_: Exception) {} }
            }
            producer.start()
            val (n, total) = try { Container.read(pin, sink) } finally { pin.close() }
            producer.join()
            failure?.let { throw it }
            EventLog.add(ctx, "quarantine_restore", "از قرنطینه بازگردانده شد", "${item.name} → $name")
            return say("بازگردانی شد: $n فایل، $total بایت، پوشهٔ «$name»")
        } catch (e: Exception) {
            try { out?.delete() } catch (_: Exception) {}
            return say("بازگردانی ناموفق (خروجی ناقص پاک شد): ${e.message ?: e.javaClass.simpleName}")
        } finally {
            busy.value = false
        }
    }

    fun deletePermanently(ctx: Context, item: VaultItem): String {
        synchronized(lock) {
            val f = blob(ctx, item.id)
            try {
                if (f.exists()) {
                    // the wrapped data key is in the header: destroying the header makes the rest unreadable even if flash keeps old blocks
                    java.io.RandomAccessFile(f, "rw").use { r -> r.seek(0); r.write(ByteArray(minOf(f.length(), 4096L).toInt())) }
                    f.delete()
                }
                save(ctx, items.value.filter { it.id != item.id })
            } catch (e: Exception) {
                return say("حذف ناموفق: " + e.javaClass.simpleName)
            }
        }
        EventLog.add(ctx, "quarantine_delete", "برای همیشه حذف شد", item.name)
        return say("«${item.name}» برای همیشه حذف شد")
    }

    // ---------------------------------------------------------------- post-quantum sealed export / import
    private fun pqPub(ctx: Context) = File(dir(ctx), "pq.pub")
    private fun pqSec(ctx: Context) = File(dir(ctx), "pq.sec")

    /** The vault's own hybrid key pair (created on first use). The secret half is wrapped by the Keystore. */
    private fun pqKeys(ctx: Context): PqSeal.Keys {
        synchronized(lock) {
            if (pqPub(ctx).exists() && pqSec(ctx).exists()) {
                return PqSeal.Keys(pqPub(ctx).readBytes(), wrapper.unwrap(pqSec(ctx).readBytes()))
            }
            val k = PqSeal.generate()
            pqSec(ctx).writeBytes(wrapper.wrap(k.secretKey))
            pqPub(ctx).writeBytes(k.publicKey)
            return k
        }
    }

    fun publicKeyText(ctx: Context): String = try { PqSeal.encodePublic(pqKeys(ctx).publicKey) } catch (e: Exception) { "" }
    fun fingerprint(ctx: Context): String = try { PqSeal.fingerprint(pqKeys(ctx).publicKey) } catch (e: Exception) { "—" }

    /** Writes Download/<name>.pqv. [recipient] is a "PQK1:…" key text; blank = this phone's own vault key. */
    fun exportSealed(ctx: Context, item: VaultItem, recipient: String): String {
        if (!busy.compareAndSet(false, true)) return say("عملیات دیگری در حال انجام است")
        try {
            if (!PqSeal.available()) return say("رمزنگاری پسا‌کوانتومی در این نسخه در دسترس نیست: " + PqSeal.lastError)
            val pub = if (recipient.isBlank()) pqKeys(ctx).publicKey else (PqSeal.decodePublic(recipient) ?: return say("کلید عمومی گیرنده معتبر نیست (باید با PQK1: شروع شود)"))
            val dirOut = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS).also { it.mkdirs() }
            val safe = item.name.replace(Regex("[^A-Za-z0-9._-]"), "_").take(40)
            val dest = File(dirOut, "$safe-${item.id.take(4)}.pqv")
            val tmp = File(dirOut, dest.name + ".tmp")
            try {
                FileOutputStream(tmp).use { fo ->
                    val sealer = PqSeal.sealer(pub, fo)
                    FileInputStream(blob(ctx, item.id)).use { VaultFormat.readBlob(wrapper, it, sealer) }
                    sealer.close()
                }
                if (dest.exists()) dest.delete()
                if (!tmp.renameTo(dest)) throw IOException("cannot move the sealed file")
            } catch (e: Exception) {
                tmp.delete()
                return say("خروجی امن ساخته نشد: ${e.message ?: e.javaClass.simpleName}")
            }
            EventLog.add(ctx, "quarantine_export", "خروجی امن PQ ساخته شد", dest.name)
            return say("ساخته شد: ${dest.path} (برای ${if (recipient.isBlank()) "کلید همین گوشی" else "کلید گیرنده"})")
        } finally {
            busy.value = false
        }
    }

    /** Opens a .pqv sealed for this phone's key and stores its content as a new quarantine item (the content is validated first). */
    fun importSealed(ctx: Context, uri: Uri): String {
        if (!busy.compareAndSet(false, true)) return say("عملیات دیگری در حال انجام است")
        val id = newId()
        val tmp = File(dir(ctx), "$id.qv.tmp")
        try {
            if (!PqSeal.available()) return say("رمزنگاری پسا‌کوانتومی در این نسخه در دسترس نیست")
            val keys = pqKeys(ctx)
            val md = MessageDigest.getInstance("SHA-256")
            try {
                val input = ctx.contentResolver.openInputStream(uri) ?: throw IOException("فایل باز نشد")
                input.use { ins ->
                    DigestOutputStream(VaultFormat.blobWriter(wrapper, FileOutputStream(tmp)), md).use { PqSeal.open(keys.secretKey, ins, it) }
                }
                // the opened content must be a well-formed container with safe paths before it is accepted
                var files = 0; var bytes = 0L
                FileInputStream(tmp).use { fi ->
                    val pin = java.io.PipedInputStream(Aead.CHUNK * 2)
                    val pout = java.io.PipedOutputStream(pin)
                    var failure: Exception? = null
                    val t = Thread {
                        try { VaultFormat.readBlob(wrapper, fi, pout) } catch (e: Exception) { failure = e } finally { try { pout.close() } catch (_: Exception) {} }
                    }
                    t.start()
                    val r = try { Container.read(pin, object : Container.Sink { override fun file(path: String, size: Long): OutputStream = NullOut }) } finally { pin.close() }
                    t.join(); failure?.let { throw it }
                    files = r.first; bytes = r.second
                }
                val name = DocumentFile.fromSingleUri(ctx, uri)?.name?.removeSuffix(".pqv") ?: "imported"
                if (!tmp.renameTo(blob(ctx, id))) throw IOException("ذخیره ناموفق")
                val item = VaultItem(id, name, if (files == 1) "file" else "folder", files, bytes, System.currentTimeMillis(), hex(md.digest()), true)
                synchronized(lock) { save(ctx, items.value + item) }
                EventLog.add(ctx, "quarantine_import", "فایل امن PQ وارد شد", name)
                return say("وارد شد: «$name» ($files فایل)")
            } catch (e: Exception) {
                tmp.delete()
                return say("باز کردن فایل امن ناموفق (کلید اشتباه یا فایل خراب): ${e.message ?: e.javaClass.simpleName}")
            }
        } finally {
            busy.value = false
        }
    }
}
