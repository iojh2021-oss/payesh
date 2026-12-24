package app.payesh

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Per-app "no internet at all". Rules are packages; the VPN looks up the owner UID of every TCP/UDP flow
 * (ConnectivityManager.getConnectionOwnerUid) and, for a blocked UID, never opens a socket: TCP gets a reset, UDP is dropped.
 * Because the VPN routes all IPv4 (including the local network) and refuses IPv6, a blocked app has no network path at all.
 *
 * Limits that no unprivileged app can remove (shown to the user in the UI):
 *  - it only works while the Payesh VPN runs; Android's "Always-on VPN + Block connections without VPN" makes the phone itself refuse traffic otherwise;
 *  - another VPN replaces this one; apps with system/root privileges can bypass any VPN;
 *  - ICMP (ping) cannot be attributed to an app, so it is dropped for everyone while any rule exists (optional switch);
 *  - work done by a system service on the app's behalf (DownloadManager, Google Play services) is owned by that service;
 *  - the app can still hand data to other apps or system services on the same phone (IPC) that do have internet.
 */
object Firewall {
    private const val PREF = "payesh_fw"
    @Volatile private var uids = IntArray(0)
    @Volatile var active = false
        private set
    @Volatile private var icmp = true
    val blockedPkgs = MutableStateFlow<Set<String>>(emptySet())
    val dropped = MutableStateFlow(0)
    private val perUid = ConcurrentHashMap<Int, AtomicInteger>()
    private val lastNote = ConcurrentHashMap<Int, Long>()
    @Volatile private var inited = false

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences(PREF, Context.MODE_PRIVATE)

    fun init(ctx: Context) {
        if (!inited) {
            synchronized(this) {
                if (!inited) {
                    val p = prefs(ctx)
                    icmp = p.getBoolean("icmp", true)
                    blockedPkgs.value = HashSet(p.getStringSet("blocked", emptySet()) ?: emptySet())
                    inited = true
                }
            }
        }
        refresh(ctx)
    }

    /** Re-resolves package names to UIDs (an app that was reinstalled gets a new UID). Cheap; called on package events and every minute. */
    fun refresh(ctx: Context) {
        val pm = ctx.applicationContext.packageManager
        val set = HashSet<Int>()
        for (pkg in blockedPkgs.value) {
            try { set.add(pm.getApplicationInfo(pkg, 0).uid) } catch (_: Exception) { /* not installed right now: the rule stays */ }
        }
        uids = set.toIntArray().also { it.sort() }
        active = blockedPkgs.value.isNotEmpty()
    }

    fun isBlocked(uid: Int): Boolean = uid >= 0 && java.util.Arrays.binarySearch(uids, uid) >= 0

    fun uidOf(ctx: Context, pkg: String): Int = try { ctx.applicationContext.packageManager.getApplicationInfo(pkg, 0).uid } catch (_: Exception) { -1 }

    fun blockedCount(uid: Int): Int = perUid[uid]?.get() ?: 0

    fun setBlocked(ctx: Context, pkg: String, on: Boolean) {
        init(ctx)
        val next = HashSet(blockedPkgs.value)
        if (on) next.add(pkg) else next.remove(pkg)
        prefs(ctx).edit().putStringSet("blocked", next).apply()
        blockedPkgs.value = next
        refresh(ctx)
        EventLog.add(ctx, "firewall_rule", if (on) "قطع کامل اینترنت فعال شد" else "قطع اینترنت برداشته شد", pkg)
        PayeshVpnService.instance?.enforceFirewall() // close connections that are already open
    }

    var dropIcmp: Boolean
        get() = icmp
        private set(v) { icmp = v }

    fun setDropIcmp(ctx: Context, on: Boolean) {
        icmp = on
        prefs(ctx).edit().putBoolean("icmp", on).apply()
    }

    fun shouldDropIcmp(): Boolean = active && icmp

    /** Counts a blocked attempt; writes at most one event per app every 10 minutes. */
    fun noteBlocked(ctx: Context, uid: Int, dest: String, proto: String) {
        dropped.update { it + 1 }
        perUid.getOrPut(uid) { AtomicInteger() }.incrementAndGet()
        val now = System.currentTimeMillis()
        val prev = lastNote[uid]
        if (prev != null && now - prev < 10 * 60_000L) return
        lastNote[uid] = now
        val pm = ctx.applicationContext.packageManager
        val pkg = try { pm.getPackagesForUid(uid)?.firstOrNull() } catch (_: Exception) { null }
        EventLog.add(ctx, "firewall_block", "اتصال برنامهٔ قطع‌شده مسدود شد", "${pkg ?: "uid $uid"} → $dest ($proto)")
    }

    /** Unit tests only. */
    internal fun setUidsForTest(u: IntArray) {
        uids = u.copyOf().also { it.sort() }
        active = u.isNotEmpty()
    }
}
