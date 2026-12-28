package app.payesh

import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.hardware.display.DisplayManager
import android.os.Build
import android.os.Environment
import android.provider.Settings
import java.io.File

/** Read-only report of what can draw over, read or control the screen. Written to Download/payesh-security.txt on request. */
object SecurityReport {
    fun export(ctx: Context): String = try {
        val pm = ctx.packageManager
        val o = StringBuilder("Payesh security report | Android ${Build.VERSION.RELEASE} | ${Build.MODEL}\n")
        fun section(title: String, block: () -> List<String>) {
            o.append("\n== ").append(title).append('\n')
            val l = try { block() } catch (e: Exception) { listOf("could not read: ${e.javaClass.simpleName}") }
            o.append(if (l.isEmpty()) "(none)" else l.joinToString("\n")).append('\n')
        }
        fun secure(key: String) = Settings.Secure.getString(ctx.contentResolver, key).orEmpty().split(':').filter { it.isNotBlank() }
        section("accessibility services ON") { secure("enabled_accessibility_services") }
        section("notification access") { secure("enabled_notification_listeners") }
        section("device admins") { (ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager).activeAdmins?.map { it.flattenToShortString() } ?: emptyList() }
        val apps = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        val ops = ctx.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        fun installer(p: String) = try {
            if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(p).installingPackageName else @Suppress("DEPRECATION") pm.getInstallerPackageName(p)
        } catch (_: Exception) { null }
        section("can draw over other apps") {
            apps.filter { it.requestedPermissions?.contains("android.permission.SYSTEM_ALERT_WINDOW") == true }.mapNotNull {
                val ai = it.applicationInfo ?: return@mapNotNull null
                val mode = ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, ai.uid, it.packageName)
                val system = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                if (mode == AppOpsManager.MODE_ALLOWED) "${it.packageName}${if (system) " (system)" else " installer=${installer(it.packageName)}"}" else null
            }
        }
        section("apps not from Google Play") {
            apps.filter { ((it.applicationInfo?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM) == 0 }
                .map { it to installer(it.packageName) }.filter { it.second != "com.android.vending" }
                .sortedByDescending { it.first.firstInstallTime }
                .map { "${it.first.packageName} installer=${it.second} installed=${java.util.Date(it.first.firstInstallTime)}" }
        }
        section("displays (a private virtual display of another app may not be listed)") {
            (ctx.getSystemService(Context.DISPLAY_SERVICE) as DisplayManager).displays.map { "#${it.displayId} ${it.name} flags=${it.flags}" }
        }
        val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS).also { it.mkdirs() }
        File(dir, "payesh-security.txt").writeText(o.toString())
        "گزارش امنیتی در payesh-security.txt ذخیره شد"
    } catch (e: Exception) {
        "گزارش امنیتی ساخته نشد: " + e.javaClass.simpleName
    }
}
