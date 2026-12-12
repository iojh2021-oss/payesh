package app.payesh

import android.content.Context
import android.os.Environment
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Local security event log in JSON Lines (one JSON object per line), ready to be shipped to a SIEM / log collector.
 * Kept on the phone (app-private), rotated at 1 MB (one old file), exported to Downloads only when the user asks.
 */
object EventLog {
    private const val MAX = 1_000_000L
    private val lock = Any()

    private fun file(ctx: Context) = File(ctx.applicationContext.filesDir, "events.jsonl")

    private fun iso(t: Long): String =
        SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }.format(Date(t))

    fun add(ctx: Context, type: String, title: String, text: String) {
        try {
            val line = JSONObject().put("ts", iso(System.currentTimeMillis())).put("source", "payesh")
                .put("type", type).put("title", title).put("text", text.take(800)).toString()
            synchronized(lock) {
                val f = file(ctx)
                if (f.length() > MAX) f.renameTo(File(f.parentFile, "events.jsonl.1"))
                f.appendText(line + "\n", Charsets.UTF_8)
            }
        } catch (_: Exception) {
        }
    }

    fun size(ctx: Context): Long = try { file(ctx).length() } catch (_: Exception) { 0L }

    /** Copies the log to Downloads/payesh-events.jsonl. Returns a message for the user. */
    fun export(ctx: Context): String = try {
        val src = file(ctx)
        if (!src.exists() || src.length() == 0L) "هنوز رویدادی ثبت نشده"
        else {
            val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
            dir.mkdirs()
            val out = File(dir, "payesh-events.jsonl")
            synchronized(lock) { src.copyTo(out, overwrite = true) }
            "ذخیره شد: ${out.path}"
        }
    } catch (e: Exception) {
        "ذخیره ناموفق (دسترسی «همهٔ فایل‌ها» لازم است): " + e.javaClass.simpleName
    }
}
