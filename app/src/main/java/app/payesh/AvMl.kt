package app.payesh

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Environment
import org.json.JSONArray
import org.json.JSONObject
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.File

/**
 * Machine-learning verdict for APKs (sideloaded apps and downloaded APK files), computed fully on the phone.
 * The model is trained in GitHub Actions (ml/), published signed (ECDSA + ML-DSA, same keys as the database) and only accepted if
 * it parses, is newer than the installed one and its signatures verify.
 *
 * Modes: 0 off, 1 shadow (default: the score is only logged, it never changes an alert), 2 active (adds to the app's risk score;
 * it never deletes or blocks anything by itself).
 */
object AvMl {
    private const val FILE = "ml-model.pmlm"
    private const val NAME = "model.pmlm"
    private const val DEFAULT_BASE = "https://raw.githubusercontent.com/iojh2021-oss/payesh/ml-model/"
    private const val MAX_MODEL = 24 * 1024 * 1024

    @Volatile private var cached: MlModel? = null
    val shadowCount = MutableStateFlow(0)
    val last = MutableStateFlow("")
    val status = MutableStateFlow("")

    private fun p(ctx: Context) = ctx.applicationContext.getSharedPreferences("payesh_ml", Context.MODE_PRIVATE)
    fun mode(ctx: Context) = p(ctx).getInt("mode", 1)
    fun setMode(ctx: Context, m: Int) = p(ctx).edit().putInt("mode", m.coerceIn(0, 2)).apply()
    private fun file(ctx: Context) = File(ctx.applicationContext.filesDir, FILE)

    private fun base(ctx: Context): String {
        val u = AvDbStore.url(ctx)
        return if (u.endsWith("/av-db/")) u.removeSuffix("av-db/") + "ml-model/" else DEFAULT_BASE
    }

    fun model(ctx: Context): MlModel? {
        cached?.let { return it }
        val f = file(ctx)
        if (!f.exists() || f.length() > MAX_MODEL) return null
        val m = MlModel.parse(f.readBytes())
        cached = m
        return m
    }

    /** Probability (0..1) that [apk] is malware, or null (no model / unreadable APK). */
    fun score(ctx: Context, apk: File): Float? {
        val m = model(ctx) ?: return null
        val v = MlFeatures.extract(m, apk) ?: return null
        return m.predict(v.dexHit, v.manHit, v.num)
    }

    /**
     * Adds the model's opinion to [f]. [apk] is the APK on disk; [eligible] is false for apps that do not need it (Play installs, system).
     * Returns [f] unchanged in shadow mode.
     */
    fun apply(ctx: Context, f: Finding?, apk: File?, name: String, eligible: Boolean): Finding? {
        if (!eligible || apk == null) return f
        val mode = mode(ctx)
        if (mode == 0) return f
        val m = model(ctx) ?: return f
        val v = try { MlFeatures.extract(m, apk) } catch (_: Exception) { null } ?: return f
        val pr = m.predict(v.dexHit, v.manHit, v.num)
        val flagged = pr >= m.threshold
        last.value = "%s: %.0f%%".format(name, pr * 100)
        if (mode == 1) {
            shadowCount.value = shadowCount.value + 1
            if (flagged) EventLog.add(ctx, "ml_shadow", name, "مدل یادگیری ماشین (حالت سایه): احتمال بدافزار %.0f%%".format(pr * 100))
            return f
        }
        if (!flagged) return f
        val add = (30 + 45 * ((pr - m.threshold) / (1f - m.threshold + 1e-6f))).toInt().coerceIn(30, 75)
        val reason = "مدل یادگیری ماشین (روی گوشی): احتمال بدافزار %.0f%%".format(pr * 100)
        val base = f ?: Finding(apk.path, 2, apk.name, apk.path, 0, 0, emptyList(), path = apk.path)
        val s = (base.score + add).coerceIn(0, 100)
        return base.copy(score = s, level = Av.level(s), reasons = listOf(reason) + base.reasons)
    }

    /** Weekly. Safe to call from a background thread. */
    fun updateIfDue(ctx: Context) {
        val lastTs = p(ctx).getLong("last_check", 0L)
        if (System.currentTimeMillis() - lastTs < 7 * 24 * 3_600_000L) return
        Plog.w("ml-model: " + updateNow(ctx))
    }

    fun updateNow(ctx: Context): String {
        val app = ctx.applicationContext
        p(app).edit().putLong("last_check", System.currentTimeMillis()).apply()
        val (bytes, err) = AvDbStore.fetchSigned(app, base(app), NAME, MAX_MODEL)
        val msg = when {
            bytes == null -> "دانلود/تأیید مدل ناموفق: $err"
            else -> {
                val m = MlModel.parse(bytes)
                val cur = model(app)
                when {
                    m == null -> "فایل مدل معتبر نیست؛ رد شد"
                    cur != null && m.modelVersion <= cur.modelVersion -> "مدل به‌روز است"
                    else -> {
                        val tmp = File(app.filesDir, "$FILE.tmp")
                        tmp.writeBytes(bytes)
                        if (tmp.renameTo(file(app))) { cached = m; "مدل جدید نصب شد (${m.dex.size + m.man.size} ویژگی)" }
                        else "ذخیرهٔ مدل ناموفق"
                    }
                }
            }
        }
        status.value = msg
        return msg
    }

    private fun salt(ctx: Context): String {
        val pr = p(ctx)
        pr.getString("salt", null)?.let { return it }
        val b = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }
        val v = b.joinToString("") { "%02x".format(it) }
        pr.edit().putString("salt", v).apply()
        return v
    }

    /**
     * Training data for the model, written next to the event log by the existing "save to Download" action: the features (only bits and
     * numbers, no names, no APK hash, no file) of apps the user trusts or that came from Google Play. The id is a salted hash that only
     * this phone can reproduce, so a public data set cannot reveal which apps are installed. Blocking: call from a background thread.
     */
    @Suppress("DEPRECATION")
    fun exportBenign(ctx: Context): String {
        val app = ctx.applicationContext
        val m = model(app) ?: return "داده‌های آموزش مدل ذخیره نشد: اول مدل را از کارت یادگیری ماشین دریافت کن"
        val pm = app.packageManager
        val trusted = AvPrefs.trusted(app)
        val salt = salt(app)
        val rows = StringBuilder()
        var n = 0
        val pkgs = try { pm.getInstalledPackages(0) } catch (_: Exception) { return "فهرست برنامه‌ها خوانده نشد" }
        for (pi in pkgs) {
            if (n >= 300) break
            val ai = pi.applicationInfo ?: continue
            val pkg = pi.packageName
            if (pkg == app.packageName) continue
            val system = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val installer = try {
                if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName else pm.getInstallerPackageName(pkg)
            } catch (_: Exception) { null }
            if (!(pkg in trusted || (!system && installer == "com.android.vending"))) continue
            val f = File(ai.sourceDir)
            val v = try { MlFeatures.extract(m, f) } catch (_: Exception) { null } ?: continue
            val sha = Av.sha256(f) ?: continue
            val id = java.security.MessageDigest.getInstance("SHA-256").digest((salt + sha).toByteArray()).joinToString("") { "%02x".format(it) }
            val num = JSONArray(); for (x in v.num) num.put(x.toDouble())
            rows.append(JSONObject().put("s", id).put("y", 0).put("src", "device").put("f", "").put("vh", m.vocabHash)
                .put("d", MlFeatures.packBits(v.dexHit)).put("m", MlFeatures.packBits(v.manHit)).put("n", num).toString()).append('\n')
            n++
        }
        if (n == 0) return "برنامه‌ای برای ذخیرهٔ ویژگی‌ها نبود (برنامه‌های مورد اعتماد یا نصب‌شده از Google Play)"
        return try {
            val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
            dir.mkdirs()
            File(dir, "payesh-ml-benign.jsonl").writeText(rows.toString(), Charsets.UTF_8)
            "ویژگی‌های $n برنامه در payesh-ml-benign.jsonl ذخیره شد"
        } catch (e: Exception) {
            "ذخیرهٔ ویژگی‌ها ناموفق: " + e.javaClass.simpleName
        }
    }

    /** Short description for the UI. */
    fun describe(ctx: Context): String {
        val m = model(ctx) ?: return "مدلی نصب نشده (بعد از اولین آموزش موفق خودکار دانلود می‌شود)"
        val info = try { org.json.JSONObject(m.info) } catch (_: Exception) { null }
        val sb = StringBuilder("ویژگی‌ها: ${m.dex.size + m.man.size + m.numCount} • آستانه %.2f".format(m.threshold))
        if (info != null) {
            sb.append(" • نمونه‌های آموزش: ").append(info.optInt("n_benign") + info.optInt("n_malware"))
            sb.append(" • AUC آزمون: %.3f".format(info.optDouble("test_auc")))
            sb.append(" • تشخیص: %.0f%%".format(info.optDouble("test_tpr") * 100))
            sb.append(" • هشدار اشتباه: %.2f%%".format(info.optDouble("test_fpr") * 100))
        }
        return sb.toString()
    }
}
