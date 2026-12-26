package app.payesh

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.database.ContentObserver
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.provider.MediaStore
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

/**
 * Real-time protection:
 *  - every install / update of an app that did not come from Google Play -> notification with the scan result
 *  - every new file in download folders -> instant detection; APKs: "scan before install?" prompt (or auto-scan)
 *  - when the system package-installer screen opens -> reminder / verdict for the latest downloaded APK
 *  - new Accessibility / Device Admin / notification-listener grants -> alert
 */
class GuardService : Service() {
    companion object {
        const val ACTION_STOP = "app.payesh.GUARD_STOP"
        private val TEMP_EXT = setOf("crdownload", "part", "tmp", "download", "partial", "temp", "opdownload", "aria2")
        private val APK_EXT = setOf("apk", "xapk", "apks", "apkm")
        private val INSTALLERS = setOf(
            "com.google.android.packageinstaller", "com.android.packageinstaller",
            "com.samsung.android.packageinstaller", "com.miui.packageinstaller"
        )
        private val STORE_NAMES = mapOf(
            "com.android.vending" to "Google Play", "com.sec.android.app.samsungapps" to "Galaxy Store",
            "com.huawei.appmarket" to "AppGallery", "com.xiaomi.mipicks" to "Xiaomi GetApps",
            "com.amazon.venezia" to "Amazon Appstore", "org.fdroid.fdroid" to "F-Droid",
            "com.farsitel.bazaar" to "کافه‌بازار", "ir.mservices.market" to "مایکت",
            "com.heytap.market" to "OPPO Store", "com.oppo.market" to "OPPO Store", "com.vivo.appstore" to "vivo Store"
        )
    }

    private var sched: ScheduledExecutorService? = null
    private var work: ExecutorService? = null
    private var recv: BroadcastReceiver? = null
    private var watcher: DownloadWatcher? = null
    private val recentKeys = ConcurrentHashMap<String, LongArray>() // normalized path -> [last time handled, file signature]
    private var mediaObs: ContentObserver? = null
    @Volatile private var mediaPending = false
    @Volatile private var mediaSince = 0L                         // MediaStore DATE_ADDED (seconds) already processed
    private val recentApks = ConcurrentLinkedDeque<Pair<String, Long>>()
    @Volatile private var lastInstallerAlert = 0L
    @Volatile private var lastPoll = 0L
    @Volatile private var envCache: AvEnv? = null
    @Volatile private var envAt = 0L
    private var tick = 0

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        Plog.init(this)
        if (intent?.action == ACTION_STOP) {
            shutdown(); stopForegroundCompat(); stopSelf(); return START_NOT_STICKY
        }
        goForeground()
        if (sched == null) begin()
        return START_STICKY
    }

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
    }

    private fun stopForegroundCompat() { try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) {} }

    private fun goForeground() {
        try {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel("guard", "محافظ آنتی‌ویروس", NotificationManager.IMPORTANCE_LOW))
            val pi = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
            val n = Notification.Builder(this, "guard").setSmallIcon(R.drawable.ic_notif)
                .setContentTitle("آنتی‌ویروس پایش").setContentText("محافظت لحظه‌ای فعال است: نصب‌ها و دانلودها زیر نظر است")
                .setContentIntent(pi).setOngoing(true).build()
            if (Build.VERSION.SDK_INT >= 34) startForeground(2, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            else startForeground(2, n)
        } catch (e: Exception) {
            Plog.w("guard foreground failed: $e")
        }
    }

    private fun env(): AvEnv {
        val now = System.currentTimeMillis()
        synchronized(this) {
            val c = envCache
            if (c != null && now - envAt < 60_000) return c
            val e = AvEnv(this).also { it.live = true }
            envCache = e
            envAt = now
            return e
        }
    }

    private fun begin() {
        lastPoll = System.currentTimeMillis()
        mediaSince = lastPoll / 1000 - 5
        AvGuardState.running.value = true
        AvGuardState.events.value = 0
        work = Executors.newFixedThreadPool(2)
        val r = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) { onPkg(i) }
        }
        val f = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(r, f, Context.RECEIVER_EXPORTED) else registerReceiver(r, f)
        recv = r
        NetScan.init(this)
        AppUpdater.init(this)
        startWatcher()
        startMediaObserver()
        sched = Executors.newSingleThreadScheduledExecutor().also {
            it.scheduleWithFixedDelay({
                try { loop() } catch (e: Exception) { Plog.w("guard loop failed: $e") }
            }, 3, 3, TimeUnit.SECONDS)
        }
        Plog.w("guard started")
    }

    private fun shutdown() {
        Plog.w("guard stopped")
        AvGuardState.running.value = false
        sched?.shutdownNow(); sched = null
        work?.shutdownNow(); work = null
        watcher?.stop(); watcher = null
        try { mediaObs?.let { contentResolver.unregisterContentObserver(it) } } catch (_: Exception) {}
        mediaObs = null
        try { recv?.let { unregisterReceiver(it) } } catch (_: Exception) {}
        recv = null
    }

    private fun startWatcher() {
        watcher?.stop()
        watcher = null
        if (!Dedup.hasAccess(this)) { AvGuardState.watched.value = 0; return }
        val w = DownloadWatcher { onNewFile(it) }
        w.start(Dedup.roots(this))
        watcher = w
        Plog.w("guard watching ${w.count()} folders")
    }

    /** Runs every 3 seconds. */
    private fun loop() {
        tick++
        checkInstaller()
        if (tick % 7 == 0) { pollFiles(); work?.execute { mediaScan() } }
        if (tick % 5 == 0 && Dedup.hasAccess(this)) {
            if ((watcher?.count() ?: 0) == 0 || watcher?.healthy() == false) startWatcher()
            if (mediaObs == null) startMediaObserver()
        }
        if (tick == 5) integrityCheck()
        if (tick % 100 == 0) {
            behaviorCheck()
            integrityCheck()
            watcher?.start(Dedup.roots(this)) // also picks up newly created folders
            Plog.w("guard alive: watching=${watcher?.count() ?: 0} allFiles=${Dedup.hasAccess(this)} usage=${UsageAccess.granted(this)} events=${AvGuardState.events.value} budget=${AvGuardState.budget.value} media=${AvGuardState.mediaEvents.value}")
        }
        if (tick == 10 || tick % 7200 == 0) { AvDbStore.updateIfDue(this); try { AvMl.updateIfDue(this) } catch (_: Exception) {} }
        if (tick == 40 || tick % 1200 == 100) periodicScan()
        if (AppUpdater.autoCheck && (tick == 90 || tick % 7200 == 3600)) Thread({ AppUpdater.autoRun(this) }, "app-update").also { it.isDaemon = true; it.start() }
        if (NetScan.on && tick % 10 == 5) try { NetScan.scan(this, true) } catch (e: Exception) { Plog.w("netscan failed: $e") }
        if (tick % 100 == 50) DashboardSync.syncIfDue(this)
        DashboardLive.ensure(this)
    }

    // ------------------------------------------------------------------ app installs

    private fun onPkg(i: Intent) {
        val pkg = i.data?.schemeSpecificPart ?: return
        val replaced = i.action == Intent.ACTION_PACKAGE_REPLACED
        try { Firewall.refresh(this) } catch (_: Exception) {}
        if (!replaced && i.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
        work?.execute { checkPackage(pkg, replaced) }
    }

    @Suppress("DEPRECATION")
    private fun installSource(pkg: String): Pair<String?, String?> = try {
        if (Build.VERSION.SDK_INT >= 30) {
            val s = packageManager.getInstallSourceInfo(pkg)
            s.installingPackageName to s.initiatingPackageName
        } else packageManager.getInstallerPackageName(pkg) to null
    } catch (_: Exception) { null to null }

    private fun describe(installer: String?, initiator: String?): String {
        val e = env()
        val base = if (installer == null) "نصب دستی (APK / منبع ناشناس)"
        else if (installer in STORE_NAMES) "فروشگاه ${STORE_NAMES[installer]}"
        else if (installer.contains("packageinstaller")) "نصب دستی (APK)"
        else "نصب‌کننده: ${e.label(installer)}"
        val ini = if (initiator != null && initiator != installer && initiator != packageName) " • توسط ${e.label(initiator)}" else ""
        return base + ini
    }

    private fun checkPackage(pkg: String, replaced: Boolean) {
        try {
            val e = env()
            if (pkg == e.self) return
            val pi = packageManager.getPackageInfo(pkg, Av.FLAGS)
            val label = pi.applicationInfo?.loadLabel(packageManager)?.toString() ?: pkg
            val (installer, initiator) = installSource(pkg)
            val fromPlay = installer == "com.android.vending"
            val f0 = Av.analyze(e, pi, label, true, true)
            // cloud reputation of the installed APK (hash only); skipped for system apps and when VirusTotal is off
            val fc = if (!fromPlay && AvCloud.enabled(this)) {
                val c = f0.sha?.let { AvCloud.check(this, it) }
                if (c != null) Av.withCloud(f0, c.mal, c.susp) else f0
            } else f0
            // on-device ML verdict for non-Play, non-system installs (shadow mode only logs it)
            val isSystem = ((pi.applicationInfo?.flags ?: 0) and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0
            val apkPath = pi.applicationInfo?.sourceDir
            val f = if (!fromPlay && !isSystem && apkPath != null)
                (try { AvMl.apply(this, fc, java.io.File(apkPath), label, true) } catch (_: Exception) { fc } ?: fc)
            else fc
            Plog.w("guard: ${if (replaced) "update" else "install"} $pkg installer=$installer score=${f.score}")
            AvGuardState.last.value = "${if (replaced) "بروزرسانی" else "نصب"}: $label"
            val src = describe(installer, initiator)
            val what = if (replaced) "بروزرسانی شد" else "نصب شد"
            if (f.level > 0 && pkg !in e.trusted) {
                AvNotify.post(
                    this, pkg.hashCode(),
                    if (f.level == 2) "⚠ برنامهٔ خطرناک $what" else "برنامهٔ مشکوک $what",
                    "$label (ریسک ${f.score})\n$src\n" + f.reasons.take(4).joinToString("\n") { "• $it" }, true,
                    listOf(AvGuard.uninstallAction(this, pkg))
                )
            } else if (!fromPlay) {
                AvNotify.post(
                    this, pkg.hashCode(),
                    "برنامه از منبع غیر Google Play $what",
                    "$label\n$src\nنتیجهٔ اسکن خودکار: مورد مشکوکی پیدا نشد (ریسک ${f.score})", false
                )
            }
        } catch (e: Exception) {
            Plog.w("guard pkg failed: $e")
        }
    }

    // ------------------------------------------------------------------ downloads

    /** Same download -> one event: ".pending-<n>-name.apk" and "name.apk" are treated as the same file. */
    private fun keyOf(f: File) = (f.parent ?: "") + "/" + f.name.replace(pendingRe, "")

    private fun onNewFile(f: File) {
        val ext = f.name.substringAfterLast('.', "").lowercase()
        if (ext in TEMP_EXT) return
        val now = System.currentTimeMillis()
        val key = keyOf(f)
        val sig = sigOf(f)
        val last = recentKeys[key]
        if (last != null) {
            val age = now - last[0]
            // the same file is reported by several sources (inotify, MediaStore, poll): handle it once;
            // a file that CHANGED (new size / time) is checked again after a short pause
            if (age < 15_000 || (last[1] == sig && age < 600_000)) return
        }
        recentKeys[key] = longArrayOf(now, sig)
        if (recentKeys.size > 2000) recentKeys.clear()
        AvGuardState.events.value = AvGuardState.events.value + 1
        if (ext in APK_EXT) Plog.w("guard: new file ${f.name}")
        work?.execute { handleFile(f, ext) }
    }

    private val pendingRe = Regex("^\\.pending-\\d+-")

    private fun sigOf(f: File): Long = f.lastModified() * 31 + f.length()

    private fun handleFile(f0: File, ext0: String) {
        try {
            var f = f0
            if (pendingRe.containsMatchIn(f0.name)) {
                // Chrome / Download Manager write ".pending-<n>-name.apk" and rename it when the download is finished
                val clean = File(f0.parentFile, f0.name.replace(pendingRe, ""))
                var tries = 0
                while (tries < 10 && !clean.isFile) { Thread.sleep(2_000); tries++ }
                if (clean.isFile) { f = clean; recentKeys[keyOf(f0)] = longArrayOf(System.currentTimeMillis(), sigOf(clean)) }
                else { recentKeys.remove(keyOf(f0)); return }
            }
            val ext = f.name.substringAfterLast('.', "").lowercase()
            if (!f.isFile || f.length() < 64) return
            val ask = AvPrefs.askBeforeScan(this)
            if (ext in APK_EXT) {
                recentApks.addFirst(f.path to System.currentTimeMillis())
                while (recentApks.size > 20) recentApks.pollLast()
                AvGuardState.last.value = "APK دانلودی: ${f.name}"
                val who = AvGuard.guessDownloader(this)?.let { "احتمالاً توسط «$it» دانلود شد (بر اساس رصد شبکه)" }
                if (ask) AvGuard.askScan(this, f, who) else AvGuard.scanAndNotify(this, f, who)
            } else {
                AvGuardState.last.value = f.name
                val r0 = Av.analyzeFile(env(), f)
                val r = if (r0 != null) (try { AvCloud.enrich(this, f, r0) } catch (_: Exception) { r0 }) else null
                if (r != null && r.level > 0 && f.path !in env().trusted)
                    AvNotify.post(
                        this, AvGuard.nid(f.path), if (r.level == 2) "⚠ فایل مخرب پیدا شد" else "فایل مشکوک پیدا شد",
                        "«${r.title}»\n" + r.reasons.take(4).joinToString("\n") { "• $it" }, true,
                        listOf(
                            AvGuard.action(this, "حذف فایل", AvGuard.ACT_DELETE, f.path, AvGuard.nid(f.path)),
                            AvGuard.action(this, "قرنطینه", AvGuard.ACT_QUAR, f.path, AvGuard.nid(f.path))
                        )
                    )
            }
        } catch (e: Exception) {
            Plog.w("guard file failed: $e")
        }
    }

    private fun walk(dir: File, depth: Int, cb: (File) -> Unit) {
        val list = try { dir.listFiles() } catch (_: Exception) { null } ?: return
        for (f in list) {
            if (f.isDirectory) { if (depth > 0 && f.name !in Av.SKIP_DIRS) walk(f, depth - 1, cb) }
            else if (f.isFile) cb(f)
        }
    }

    /** Safety net in case an inotify event is missed (e.g. folders we could not watch). */
    private fun pollFiles() {
        if (!Dedup.hasAccess(this)) return
        val since = lastPoll - 5_000
        lastPoll = System.currentTimeMillis()
        for (r in Dedup.roots(this)) for (d in Av.SMART_DIRS) {
            val dir = File(r, d)
            if (!dir.isDirectory) continue
            walk(dir, 2) { f ->
                if (f.lastModified() > since && f.name.substringAfterLast('.', "").lowercase() in APK_EXT) onNewFile(f)
            }
        }
        for (r in Dedup.roots(this)) walk(r, 1) { f ->
            if (f.lastModified() > since && f.name.substringAfterLast('.', "").lowercase() in APK_EXT) onNewFile(f)
        }
    }

    // ------------------------------------------------------------------ MediaStore observer

    /**
     * Catches new files anywhere the system indexes them (downloads by any browser / store / app), including
     * folders the inotify budget did not cover. Photos, videos and audio are skipped to keep it cheap.
     */
    private fun startMediaObserver() {
        if (!Dedup.hasAccess(this)) return
        val o = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean) {
                if (mediaPending) return
                mediaPending = true
                work?.execute {
                    try { Thread.sleep(1_500); mediaScan() } catch (_: Exception) {} finally { mediaPending = false }
                }
            }
        }
        try {
            contentResolver.registerContentObserver(MediaStore.Files.getContentUri("external"), true, o)
            mediaObs = o
            Plog.w("guard: MediaStore observer active")
        } catch (e: Exception) {
            Plog.w("guard: MediaStore observer failed: $e")
        }
    }

    private val mediaLock = Any()

    /**
     * Reads files added since the last cursor, oldest first and page by page, so a burst of more than one page
     * (for example an extracted archive) is never skipped.
     */
    private fun mediaScan() {
        if (!Dedup.hasAccess(this)) return
        synchronized(mediaLock) {
            try {
                val cols = arrayOf(MediaStore.Files.FileColumns.DATA, MediaStore.Files.FileColumns.DATE_ADDED, MediaStore.Files.FileColumns.MIME_TYPE)
                var rounds = 0
                while (rounds < 5 && sched != null) {
                    rounds++
                    val since = mediaSince - 2
                    var maxAdded = mediaSince
                    var n = 0
                    // Bundle form: newer Android versions reject a "LIMIT" hidden inside the sort-order string
                    val q = android.os.Bundle().apply {
                        putString(android.content.ContentResolver.QUERY_ARG_SQL_SELECTION, MediaStore.Files.FileColumns.DATE_ADDED + " >= ?")
                        putStringArray(android.content.ContentResolver.QUERY_ARG_SQL_SELECTION_ARGS, arrayOf(since.toString()))
                        putString(android.content.ContentResolver.QUERY_ARG_SQL_SORT_ORDER, MediaStore.Files.FileColumns.DATE_ADDED + " ASC")
                        putInt(android.content.ContentResolver.QUERY_ARG_LIMIT, 200)
                    }
                    contentResolver.query(MediaStore.Files.getContentUri("external"), cols, q, null)?.use { c ->
                        while (c.moveToNext()) {
                            n++
                            val path = c.getString(0) ?: continue
                            val added = c.getLong(1)
                            val mime = c.getString(2) ?: ""
                            if (added > maxAdded) maxAdded = added
                            if (mime.startsWith("image/") || mime.startsWith("video/") || mime.startsWith("audio/")) continue
                            if (path.contains("/Android/data/") || path.contains("/Android/obb/")) continue
                            val f = File(path)
                            if (!f.isFile) continue
                            AvGuardState.mediaEvents.value = AvGuardState.mediaEvents.value + 1
                            onNewFile(f)
                        }
                    }
                    val advanced = maxAdded > mediaSince
                    mediaSince = maxAdded
                    if (n < 200 || !advanced) break
                }
            } catch (e: Exception) {
                Plog.w("media scan failed: $e")
            }
        }
    }

    // ------------------------------------------------------------------ installer screen

    /** Detects the system package-installer screen coming to the front (needs Usage access). */
    private fun checkInstaller() {
        if (!UsageAccess.granted(this)) return
        val usm = getSystemService(UsageStatsManager::class.java) ?: return
        val now = System.currentTimeMillis()
        val ev = usm.queryEvents(now - 4_000, now)
        val e = UsageEvents.Event()
        var hit = false
        while (ev.hasNextEvent()) {
            ev.getNextEvent(e)
            if (e.eventType == UsageEvents.Event.ACTIVITY_RESUMED && (e.packageName in INSTALLERS || e.packageName.contains("packageinstaller"))) hit = true
        }
        if (hit && now - lastInstallerAlert > 20_000) {
            lastInstallerAlert = now
            work?.execute { onInstallerOpened() }
        }
    }

    private fun onInstallerOpened() {
        try {
            val now = System.currentTimeMillis()
            val cand = recentApks.firstOrNull { now - it.second < 15 * 60_000 && File(it.first).isFile }
            if (cand == null) {
                AvNotify.post(
                    this, 3, "نصب برنامه در حال شروع است",
                    "فایل APK تازه‌ای در پوشه‌های دانلود پیدا نشد. بعد از نصب، برنامه به‌صورت خودکار اسکن می‌شود.", false
                )
                return
            }
            val f = File(cand.first)
            val cached = AvGuard.results[f.path]
            val who = AvGuard.guessDownloader(this)?.let { "احتمالاً توسط «$it» دانلود شده" }
            if (cached == null) {
                if (AvPrefs.askBeforeScan(this)) AvGuard.askScan(this, f, who) else AvGuard.scanAndNotify(this, f, who)
            } else AvGuard.scanAndNotify(this, f, who) // re-report the stored verdict right before the install
        } catch (e: Exception) {
            Plog.w("installer check failed: $e")
        }
    }

    // ------------------------------------------------------------------ system integrity indicators

    private fun integrityText(code: String, detail: String): String? = when (code) {
        "SU_BINARY" -> "فایل su (دسترسی روت) روی دستگاه پیدا شد: $detail"
        "MAGISK", "MAGISK_MOUNT" -> "ردپای Magisk / روت‌کردن پیدا شد"
        "INSECURE_BUILD" -> "سیستم‌عامل در حالت ناامن (ro.secure=0) اجرا می‌شود"
        "DEBUGGABLE_BUILD" -> "سیستم‌عامل در حالت دیباگ (ro.debuggable=1) است"
        "TEST_KEYS" -> "سیستم‌عامل با کلیدهای آزمایشی (test-keys) امضا شده، یعنی رام غیررسمی است"
        "VERIFIED_BOOT" -> "Verified Boot در حالت سالم نیست ($detail)؛ ممکن است سیستم تغییر کرده باشد"
        "BOOTLOADER_UNLOCKED" -> "بوت‌لودر قفل‌نشده است؛ تغییر سیستم/کرنل ممکن است"
        "SELINUX_PERMISSIVE" -> "SELinux در حالت Permissive است؛ لایهٔ امنیتی اصلی غیرفعال است"
        "HOOK_LIBRARY" -> "کتابخانهٔ هوک/تزریق ($detail) داخل پردازش‌ها دیده شد"
        "TRACED" -> "یک ردیاب/دیباگر (ptrace، PID $detail) به پردازش پایش وصل شده است"
        "SYSTEM_RW" -> "پارتیشن سیستم ($detail) با دسترسی نوشتن (rw) مونت شده؛ سیستم ممکن است دستکاری شده باشد"
        else -> null
    }

    /**
     * Reports NEW user-space tamper indicators (root, unlocked bootloader, permissive SELinux, hooking frameworks).
     * This cannot see kernel-level rootkits: those can hide from any non-privileged check.
     */
    private fun integrityCheck() {
        if (!NativeEngine.ok) return
        val res = try { NativeEngine.integrityProbe() } catch (_: Throwable) { null } ?: return
        val cur = res.toSet()
        val sp = getSharedPreferences("guard_integrity", Context.MODE_PRIVATE)
        val prev = sp.getStringSet("seen", null)
        sp.edit().putStringSet("seen", cur).apply()
        AvGuardState.integrity.value = cur.size
        for (line in cur) {
            if (prev != null && line in prev) continue
            val p = line.split('|', limit = 3)
            if (p.size < 2) continue
            if (prev == null && p[0] != "H") continue // first run: only raise high-severity findings
            val txt = integrityText(p[1], p.getOrElse(2) { "" }) ?: continue
            AvNotify.post(
                this, ("int:" + p[1]).hashCode(), "هشدار سلامت سیستم",
                txt + "\nاین بررسی در سطح برنامه است و روت‌کیت‌های کرنل را نمی‌تواند ببیند.", p[0] == "H"
            )
        }
    }

    // ------------------------------------------------------------------ periodic scan of installed apps

    private val periodicRunning = java.util.concurrent.atomic.AtomicBoolean(false)

    /**
     * Installs are checked when they happen; this re-checks what is already installed: new / updated apps, and EVERY
     * third-party app again whenever the threat database version changes (new signatures can flag old apps).
     */
    private fun periodicScan() {
        if (!periodicRunning.compareAndSet(false, true)) return
        Thread({
            try { doPeriodicScan() } catch (e: Exception) { Plog.w("periodic scan failed: $e") } finally { periodicRunning.set(false) }
        }, "guard-periodic").also { it.isDaemon = true; it.priority = Thread.MIN_PRIORITY; it.start() }
    }

    private fun doPeriodicScan() {
        val sp = getSharedPreferences("guard_periodic", Context.MODE_PRIVATE)
        val dbVer = AvDbStore.load(this).version
        val sameDb = sp.getInt("db", -1) == dbVer
        val prevSeen = HashMap<String, String>()
        for (x in sp.getStringSet("seen", null) ?: emptySet()) {
            val i = x.lastIndexOf('|')
            if (i > 0) prevSeen[x.substring(0, i)] = x.substring(i + 1)
        }
        val notified = HashSet(sp.getStringSet("notified", null) ?: emptySet())
        val e = AvEnv(this)
        @Suppress("DEPRECATION")
        val all = try { packageManager.getInstalledPackages(0) } catch (_: Exception) { return }
        val nowSeen = HashMap<String, String>()
        var checked = 0
        val suspicious = ArrayList<String>()
        for (info in all) {
            if (sched == null) return // service stopped
            val pkg = info.packageName
            val flags = info.applicationInfo?.flags ?: 0
            if (pkg == e.self || (flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0 || pkg in e.trusted) continue
            val stamp = info.lastUpdateTime.toString()
            nowSeen[pkg] = stamp
            if (sameDb && prevSeen[pkg] == stamp) continue
            try {
                @Suppress("DEPRECATION")
                val pi = packageManager.getPackageInfo(pkg, Av.FLAGS)
                val label = pi.applicationInfo?.loadLabel(packageManager)?.toString() ?: pkg
                val f = Av.analyze(e, pi, label, true, true)
                checked++
                if (f.level > 0) {
                    val key = "$pkg|$stamp|${f.level}|$dbVer"
                    if (notified.add(key)) {
                        if (f.level == 2) {
                            AvNotify.post(
                                this, pkg.hashCode(), "⚠ برنامهٔ خطرناک در بررسی دوره‌ای",
                                "$label (ریسک ${f.score})\n" + f.reasons.take(4).joinToString("\n") { "• $it" }, true,
                                listOf(AvGuard.uninstallAction(this, pkg))
                            )
                        } else suspicious.add(label)
                    }
                }
            } catch (ex: Exception) {
                Plog.w("periodic: $pkg failed: $ex")
            }
            try { Thread.sleep(150) } catch (_: InterruptedException) { return } // stay gentle on CPU / battery
        }
        if (suspicious.isNotEmpty()) {
            AvNotify.post(
                this, 7, "${suspicious.size} برنامهٔ مشکوک در بررسی دوره‌ای",
                suspicious.take(6).joinToString("\n") { "• $it" } + "\nجزئیات را در تب آنتی‌ویروس (اسکن کامل) ببین.", false
            )
        }
        sp.edit()
            .putInt("db", dbVer)
            .putStringSet("seen", nowSeen.map { "${it.key}|${it.value}" }.toSet())
            .putStringSet("notified", notified.toList().takeLast(500).toSet())
            .putLong("last", System.currentTimeMillis()).apply()
        Plog.w("periodic scan: checked=$checked suspicious=${suspicious.size} db=v$dbVer")
    }

    // ------------------------------------------------------------------ dangerous capability grants

    /** Alerts when a new Accessibility service / Device Admin / notification listener appears. */
    private fun behaviorCheck() {
        val e = AvEnv(this)
        val now = HashSet<String>()
        e.a11y.forEach { now.add("a:$it") }
        e.admins.forEach { now.add("d:$it") }
        e.notif.forEach { now.add("n:$it") }
        val prev = AvPrefs.snapshot(this)
        AvPrefs.setSnapshot(this, now)
        if (prev == null) return
        for (x in now - prev) {
            val pkg = x.substring(2)
            if (pkg == e.self || e.isSystem(pkg) || pkg in e.trusted) continue
            val what = when (x[0]) {
                'a' -> "سرویس Accessibility"
                'd' -> "دسترسی مدیر دستگاه"
                else -> "دسترسی خواندن اعلان‌ها"
            }
            AvNotify.post(
                this, x.hashCode(), "دسترسی حساس جدید",
                "${e.label(pkg)}: $what فعال شد. اگر خودت انجام نداده‌ای، برنامه را بررسی یا حذف کن.", true
            )
        }
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED && AvPrefs.enabled(ctx)) {
            try { ctx.startForegroundService(Intent(ctx, GuardService::class.java)) } catch (_: Exception) {}
        }
        if (intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) { // the app was just updated: bring back what was running
            if (AvPrefs.enabled(ctx)) try { ctx.startForegroundService(Intent(ctx, GuardService::class.java)) } catch (_: Exception) {}
            val wanted = ctx.getSharedPreferences("vpn_state", Context.MODE_PRIVATE).getBoolean("wanted", false)
            if (wanted && try { android.net.VpnService.prepare(ctx) == null } catch (_: Exception) { false }) {
                try { ctx.startForegroundService(Intent(ctx, PayeshVpnService::class.java)) } catch (e: Exception) { Plog.w("vpn restart after update failed: $e") }
            }
        }
    }
}
