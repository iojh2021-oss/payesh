package app.payesh

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import java.util.concurrent.ConcurrentHashMap

/**
 * Active web protection: a DNS query for a domain on the malicious list (C2 / malware distribution / stalkerware) is answered
 * locally with NXDOMAIN, so the app never learns the address. Works on the plain DNS the VPN sees (UDP/53), with or without the
 * encrypted-DNS option. It cannot stop an app that resolves names itself (its own DoH, hard-coded IPs).
 */
object Blocker {
    private const val PREF = "payesh_block"
    @Volatile var enabled = true
    private var inited = false
    val count = MutableStateFlow(0)
    val last = MutableStateFlow("")
    private val seen = ConcurrentHashMap<String, Long>()

    fun init(ctx: Context) {
        if (inited) return
        inited = true
        enabled = ctx.applicationContext.getSharedPreferences(PREF, Context.MODE_PRIVATE).getBoolean("on", true)
    }

    fun setEnabled(ctx: Context, on: Boolean) {
        enabled = on
        ctx.applicationContext.getSharedPreferences(PREF, Context.MODE_PRIVATE).edit().putBoolean("on", on).apply()
    }

    /** Family name when [host] (or a parent domain) is on the malicious list, else null. */
    fun check(ctx: Context, host: String): String? {
        if (!enabled) return null
        return try { AvDbStore.load(ctx).domainHit(host) } catch (_: Exception) { null }
    }

    /**
     * DNS reply NXDOMAIN for the query [q] (header + one question). null when [q] is not a plain single-question query.
     * Pure function (no Android classes), covered by unit tests.
     */
    fun nxdomain(q: ByteArray): ByteArray? {
        if (q.size < 17) return null
        if ((q[2].toInt() and 0xF8) != 0) return null          // a response, or an opcode other than QUERY
        if (Pkt.u16(q, 4) != 1) return null                     // exactly one question
        var p = 12
        var guard = 0
        while (p < q.size) {
            val l = q[p].toInt() and 0xff
            if (l == 0) { p++; break }
            if ((l and 0xc0) != 0) return null                  // compression pointers do not occur in a question
            p += 1 + l
            if (++guard > 130) return null
        }
        val end = p + 4                                         // QTYPE + QCLASS
        if (end > q.size) return null
        val r = ByteArray(end)
        System.arraycopy(q, 0, r, 0, end)
        r[2] = (0x80 or (q[2].toInt() and 0x01)).toByte()       // QR = 1, RD copied
        r[3] = 0x83.toByte()                                    // RA = 1, RCODE = 3 (NXDOMAIN)
        for (i in 6..11) r[i] = 0                               // no answer / authority / additional records
        return r
    }

    fun report(ctx: Context, uid: Int, host: String, family: String) {
        count.value = count.value + 1
        last.value = "$host ($family)"
        val now = System.currentTimeMillis()
        val key = "$uid|${host.lowercase()}"
        val prev = seen[key]
        if (prev != null && now - prev < 10 * 60_000L) return
        seen[key] = now
        if (seen.size > 500) seen.clear()
        val app = ctx.applicationContext
        val pm = app.packageManager
        val pkg = try { pm.getPackagesForUid(uid)?.firstOrNull() } catch (_: Exception) { null }
        val label = if (pkg != null) try { pm.getApplicationInfo(pkg, 0).loadLabel(pm).toString() } catch (_: Exception) { pkg } else "نامشخص (uid $uid)"
        AvState.netThreats.value = listOf(NetThreat(uid, label, pkg, host, family, now)) + AvState.netThreats.value.take(99)
        AvNotify.alert(app, key.hashCode(), "⛔ اتصال به دامنهٔ مخرب مسدود شد", "$label می‌خواست به $host ($family) وصل شود")
        Plog.w("blocker: $label -> $host ($family) blocked")
    }
}
