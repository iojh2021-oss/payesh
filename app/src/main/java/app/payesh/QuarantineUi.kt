package app.payesh

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.provider.Settings
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContract
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlin.concurrent.thread

// ------------------------------------------------------------------ system pickers (read AND write grant, so the original can be removed)
private class PickAnyFile : ActivityResultContract<Unit, Uri?>() {
    override fun createIntent(context: Context, input: Unit) = Intent(Intent.ACTION_OPEN_DOCUMENT)
        .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
    override fun parseResult(resultCode: Int, intent: Intent?): Uri? = if (resultCode == Activity.RESULT_OK) intent?.data else null
}

private class PickTree : ActivityResultContract<Unit, Uri?>() {
    override fun createIntent(context: Context, input: Unit) = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
    override fun parseResult(resultCode: Int, intent: Intent?): Uri? = if (resultCode == Activity.RESULT_OK) intent?.data else null
}

private class AppRow(val pkg: String, val label: String, val uid: Int, val system: Boolean)

private fun loadApps(ctx: Context, showSystem: Boolean): List<AppRow> {
    val pm = ctx.packageManager
    return try {
        pm.getInstalledApplications(0).asSequence()
            .filter { it.packageName != ctx.packageName }
            .filter { showSystem || (it.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) == 0 }
            .map { AppRow(it.packageName, try { it.loadLabel(pm).toString() } catch (_: Exception) { it.packageName }, it.uid,
                (it.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0) }
            .sortedBy { it.label.lowercase() }.toList()
    } catch (_: Exception) { emptyList() }
}

private fun copy(ctx: Context, text: String) {
    (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("payesh", text))
    Toast.makeText(ctx, "کپی شد", Toast.LENGTH_SHORT).show()
}

private fun human(b: Long): String = when {
    b >= 1L shl 30 -> "%.1f GB".format(b / 1073741824.0)
    b >= 1L shl 20 -> "%.1f MB".format(b / 1048576.0)
    b >= 1L shl 10 -> "%.0f KB".format(b / 1024.0)
    else -> "$b B"
}

// ------------------------------------------------------------------ the one card on the antivirus page
@Composable
fun QuarantineEntryCard(ctx: Context) {
    var open by remember { mutableStateOf(false) }
    val blocked by Firewall.blockedPkgs.collectAsState()
    val items by Vault.items.collectAsState()
    LaunchedEffect(Unit) { withContext(Dispatchers.IO) { Firewall.init(ctx); Vault.load(ctx) } }
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(24.dp)).background(CardBg).padding(16.dp)) {
        Text("قرنطینه و فایروال دستی", color = Color.White, fontWeight = FontWeight.Bold)
        Text(
            "قطع کامل اینترنت هر برنامه، و قرنطینهٔ رمزشدهٔ فایل یا پوشه (AES-256-GCM؛ خروجی امن با ML-KEM-768 + X25519).",
            color = Muted, fontSize = 11.sp
        )
        Text("${blocked.size} برنامه بدون اینترنت  •  ${items.size} مورد در قرنطینه", color = Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 6.dp))
        Spacer(Modifier.height(8.dp))
        AvBtn("باز کردن", true, Accent, Modifier.fillMaxWidth()) { open = true }
    }
    if (open) QuarantineDialog(ctx) { open = false }
}

// ------------------------------------------------------------------ full-screen manager
@Composable
private fun QuarantineDialog(ctx: Context, onClose: () -> Unit) {
    Dialog(onDismissRequest = onClose, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(Modifier.fillMaxSize(), color = Bg) {
            var tab by remember { mutableStateOf(0) }
            Column(Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding()) {
                Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text("قرنطینه و فایروال دستی", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 16.sp, modifier = Modifier.weight(1f))
                    AvBtn("بستن", false, Accent, Modifier) { onClose() }
                }
                Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    AvBtn("برنامه‌ها", tab == 0, Accent, Modifier.weight(1f)) { tab = 0 }
                    AvBtn("فایل و پوشه", tab == 1, Accent, Modifier.weight(1f)) { tab = 1 }
                    AvBtn("رمزنگاری و حدود", tab == 2, Accent, Modifier.weight(1f)) { tab = 2 }
                }
                Spacer(Modifier.height(8.dp))
                var showSystem by remember { mutableStateOf(false) }
                var query by remember { mutableStateOf("") }
                var tick by remember { mutableStateOf(0) }
                LaunchedEffect(Unit) { while (true) { delay(2000); tick++ } }
                val apps by produceState(emptyList<AppRow>(), showSystem) { value = withContext(Dispatchers.IO) { loadApps(ctx, showSystem) } }
                LazyColumn(Modifier.weight(1f).fillMaxWidth(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    when (tab) {
                        0 -> appsTab(ctx, apps, tick, query, { query = it }, showSystem) { showSystem = it }
                        1 -> vaultTab(ctx)
                        else -> infoTab()
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------------ tab 1: apps
private fun LazyListScope.appsTab(
    ctx: Context, apps: List<AppRow>, tick: Int, query: String, setQuery: (String) -> Unit, showSystem: Boolean, setShowSystem: (Boolean) -> Unit
) {
    item {
        // The state is read here on every tick (2 s) so the panel follows reality.
        val up = remember(tick) { PayeshVpnService.instance?.isUp == true }
        val (alwaysOn, lockdown) = remember(tick) { PayeshVpnService.instance?.lockState() ?: (false to false) }
        val total by Firewall.dropped.collectAsState()
        Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(18.dp)).background(CardBg).padding(14.dp)) {
            Text("وضعیت حفاظت", color = Color.White, fontWeight = FontWeight.Bold)
            Text(if (up) "✓ VPN پایش روشن است؛ قطع اینترنت اعمال می‌شود" else "✗ VPN پایش خاموش است؛ در این حالت هیچ برنامه‌ای مسدود نمی‌شود", color = if (up) Accent else Orange, fontSize = 12.sp, modifier = Modifier.padding(top = 4.dp))
            Text(
                if (lockdown) "✓ قفل سیستم فعال است (Always-on + بلاک اتصال بدون VPN): حتی با قطع VPN هم اینترنت باز نمی‌شود"
                else if (alwaysOn) "◐ Always-on روشن است ولی «بلاک اتصال‌های بدون VPN» خاموش؛ هنگام قطع VPN اینترنت آزاد می‌شود"
                else "✗ قفل سیستم خاموش است: اگر VPN قطع شود (یا VPN دیگری روشن شود)، برنامه‌های مسدودشده دوباره اینترنت می‌گیرند",
                color = if (lockdown) Accent else Orange, fontSize = 12.sp, modifier = Modifier.padding(top = 4.dp)
            )
            Text("تعداد کل اتصال‌های مسدودشده در این نشست: $total", color = Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 4.dp))
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                if (!up) AvBtn("روشن‌کردن VPN", true, Accent, Modifier.weight(1f)) {
                    val ok = try { VpnService.prepare(ctx) == null } catch (_: Exception) { false }
                    if (ok) ctx.startForegroundService(Intent(ctx, PayeshVpnService::class.java))
                    else Toast.makeText(ctx, "اول VPN را یک‌بار از صفحهٔ اصلی روشن کن تا مجوزش داده شود", Toast.LENGTH_LONG).show()
                }
                AvBtn("قفل VPN سیستم", !lockdown, Accent, Modifier.weight(1f)) {
                    ctx.startActivity(Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                }
            }
            Text("برای قفل: در تنظیمات VPN روی چرخ‌دندهٔ «Payesh» بزن و «Always-on VPN» و «Block connections without VPN» را روشن کن.", color = Muted, fontSize = 10.sp, modifier = Modifier.padding(top = 6.dp))
        }
    }
    item {
        var icmp by remember { mutableStateOf(Firewall.dropIcmp) }
        Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(18.dp)).background(CardBg).padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("بستن ping (ICMP) هنگام فعال بودن قرنطینه", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                Text("ping را نمی‌شود به یک برنامه نسبت داد و می‌تواند راه نشت اطلاعات باشد؛ پس با وجود قاعده برای همه بسته می‌شود. ping در Termux و ابزارهای مشابه تا آن موقع کار نمی‌کند.", color = Muted, fontSize = 11.sp)
            }
            Toggle(icmp) { icmp = it; Firewall.setDropIcmp(ctx, it) }
        }
    }
    item {
        OutlinedTextField(query, setQuery, label = { Text("جست‌وجوی برنامه") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Row(Modifier.fillMaxWidth().padding(top = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("نمایش برنامه‌های سیستمی", color = Muted, fontSize = 12.sp, modifier = Modifier.weight(1f))
            Toggle(showSystem) { setShowSystem(it) }
        }
    }
    item {
        val blocked by Firewall.blockedPkgs.collectAsState()
        Text("${blocked.size} برنامه بدون اینترنت. روشن‌کردن کلید یعنی هیچ اتصال TCP/UDP، DNS یا شبکهٔ محلی برای آن برنامه باز نمی‌شود.", color = Muted, fontSize = 11.sp)
    }
    val q = query.trim().lowercase()
    item(key = "apps-list") {
        val blocked by Firewall.blockedPkgs.collectAsState()
        val shown = remember(apps, blocked, q) {
            apps.filter { q.isEmpty() || it.label.lowercase().contains(q) || it.pkg.lowercase().contains(q) }
                .sortedWith(compareByDescending<AppRow> { it.pkg in blocked }.thenBy { it.label.lowercase() })
        }
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            // a plain Column is fine here: the list is bounded by the installed apps and the outer LazyColumn does the scrolling for items below
            for (a in shown.take(60)) AppRowCard(ctx, a, a.pkg in blocked)
            if (shown.size > 60) Text("${shown.size - 60} برنامهٔ دیگر؛ با جست‌وجو محدودش کن.", color = Muted, fontSize = 11.sp)
            if (shown.isEmpty()) Text("برنامه‌ای پیدا نشد", color = Muted, fontSize = 12.sp)
        }
    }
}

@Composable
private fun AppRowCard(ctx: Context, a: AppRow, isBlocked: Boolean) {
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(18.dp)).background(CardBg).padding(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(a.label + if (a.system) "  (سیستمی)" else "", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                Text(a.pkg, color = Muted, fontSize = 10.sp)
                if (isBlocked) Text("بدون اینترنت • ${Firewall.blockedCount(a.uid)} تلاش مسدود شد", color = Orange, fontSize = 11.sp)
            }
            Toggle(isBlocked) { on -> thread(isDaemon = true) { Firewall.setBlocked(ctx, a.pkg, on) } }
        }
        if (isBlocked) {
            Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                Text("اطلاعات برنامه", color = Accent, fontSize = 12.sp, modifier = Modifier.clickable {
                    ctx.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${a.pkg}")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                })
                Text("حذف برنامه", color = Orange, fontSize = 12.sp, modifier = Modifier.clickable {
                    ctx.startActivity(Intent(Intent.ACTION_DELETE, Uri.parse("package:${a.pkg}")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                })
                Text("دستورهای ADB", color = Accent, fontSize = 12.sp, modifier = Modifier.clickable {
                    copy(ctx, "adb shell pm suspend ${a.pkg}\nadb shell cmd connectivity set-package-networking-enabled false ${a.pkg}")
                })
            }
            Text("توقف و غیرفعال‌سازی خود برنامه بدون دسترسی ویژه برای من ممکن نیست؛ «اطلاعات برنامه» همان صفحهٔ سیستم است (Force stop / Disable). دستورهای ADB لایهٔ سخت‌تری می‌دهند ولی نیاز به ADB بی‌سیم یا Shizuku دارند و روی همهٔ گوشی‌ها کار نمی‌کنند.", color = Muted, fontSize = 10.sp, modifier = Modifier.padding(top = 4.dp))
        }
    }
}

// ------------------------------------------------------------------ tab 2: files and folders
private fun LazyListScope.vaultTab(ctx: Context) {
    item {
        val busy by Vault.busy.collectAsState()
        val msg by Vault.message.collectAsState()
        val list by Vault.items.collectAsState()
        var recipient by remember { mutableStateOf("") }
        var restoring by remember { mutableStateOf<VaultItem?>(null) }
        var deleting by remember { mutableStateOf<VaultItem?>(null) }
        val pickFile = rememberLauncherForActivityResult(PickAnyFile()) { u -> if (u != null) thread(isDaemon = true) { Vault.quarantineFile(ctx, u) } }
        val pickDir = rememberLauncherForActivityResult(PickTree()) { u -> if (u != null) thread(isDaemon = true) { Vault.quarantineTree(ctx, u) } }
        val pickPqv = rememberLauncherForActivityResult(PickAnyFile()) { u -> if (u != null) thread(isDaemon = true) { Vault.importSealed(ctx, u) } }
        val pickRestore = rememberLauncherForActivityResult(PickTree()) { u ->
            val target = restoring
            if (u != null && target != null) thread(isDaemon = true) { Vault.restore(ctx, target, u) }
            restoring = null
        }
        var fp by remember { mutableStateOf("…") }
        LaunchedEffect(Unit) { fp = withContext(Dispatchers.IO) { Vault.fingerprint(ctx) } }

        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(18.dp)).background(CardBg).padding(14.dp)) {
                Text("قرنطینهٔ فایل یا پوشه", color = Color.White, fontWeight = FontWeight.Bold)
                Text("فایل یا پوشه با AES-256-GCM رمز می‌شود و در فضای خصوصی برنامه می‌ماند؛ هیچ برنامهٔ دیگری نمی‌تواند بازش کند یا اجرایش کند. بعد از اینکه نسخهٔ رمزشده خوانده و با اصل مقایسه شد، اصل پاک می‌شود. اگر هر مرحله خطا بدهد، اصل دست‌نخورده می‌ماند.", color = Muted, fontSize = 11.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    AvBtn("انتخاب فایل", true, Accent, Modifier.weight(1f)) { if (!busy) pickFile.launch(Unit) }
                    AvBtn("انتخاب پوشه", true, Accent, Modifier.weight(1f)) { if (!busy) pickDir.launch(Unit) }
                }
                Text("اندروید انتخاب بعضی پوشه‌های ریشه (مثل خود Download) را نمی‌پذیرد؛ زیرپوشه را انتخاب کن.", color = Muted, fontSize = 10.sp, modifier = Modifier.padding(top = 6.dp))
                if (busy) Text("در حال انجام…", color = Accent, fontSize = 12.sp, modifier = Modifier.padding(top = 6.dp))
                if (msg.isNotEmpty()) Text(msg, color = Color.White, fontSize = 12.sp, modifier = Modifier.padding(top = 6.dp))
            }
            for (v in list) {
                Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(18.dp)).background(CardBg).padding(12.dp)) {
                    Text(v.name, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                    Text((if (v.kind == "folder") "پوشه" else "فایل") + " • ${v.files} فایل • ${human(v.bytes)} • SHA-256 ${v.sha256.take(16)}…", color = Muted, fontSize = 10.sp)
                    if (!v.originalRemoved) Text("فایل اصلی حذف نشد؛ خودت پاکش کن", color = Orange, fontSize = 11.sp)
                    Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                        Text("بازگردانی", color = Accent, fontSize = 12.sp, modifier = Modifier.clickable { if (!busy) { restoring = v; pickRestore.launch(Unit) } })
                        Text("خروجی امن PQ", color = Accent, fontSize = 12.sp, modifier = Modifier.clickable { if (!busy) thread(isDaemon = true) { Vault.exportSealed(ctx, v, recipient) } })
                        Text("حذف دائمی", color = Orange, fontSize = 12.sp, modifier = Modifier.clickable { if (!busy) deleting = v })
                    }
                }
            }
            if (list.isEmpty()) Text("چیزی در قرنطینه نیست", color = Muted, fontSize = 12.sp)
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(18.dp)).background(CardBg).padding(14.dp)) {
                Text("کلید پسا‌کوانتومی (ML-KEM-768 + X25519)", color = Color.White, fontWeight = FontWeight.Bold)
                Text("اثر انگشت کلید این گوشی: $fp", color = Muted, fontSize = 11.sp)
                Text("«خروجی امن PQ» یک فایل .pqv در Download می‌سازد که فقط صاحب کلید می‌تواند بازش کند. اگر کادر زیر خالی باشد برای کلید همین گوشی بسته می‌شود (پشتیبان)؛ اگر کلید عمومی کس دیگری (PQK1:…) را بچسبانی، فقط او می‌تواند بازش کند.", color = Muted, fontSize = 11.sp)
                OutlinedTextField(recipient, { recipient = it }, label = { Text("کلید عمومی گیرنده (اختیاری)") }, singleLine = true, modifier = Modifier.fillMaxWidth().padding(top = 6.dp))
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    AvBtn("کپی کلید عمومی من", false, Accent, Modifier.weight(1f)) { thread(isDaemon = true) { val k = Vault.publicKeyText(ctx); copy(ctx, k) } }
                    AvBtn("ورود فایل .pqv", false, Accent, Modifier.weight(1f)) { if (!busy) pickPqv.launch(Unit) }
                }
                Text("کلید خصوصی فقط روی همین گوشی و رمز‌شده با Keystore می‌ماند. با حذف برنامه یا پاک‌کردن داده‌ها، فایل‌های .pqv که برای کلید همین گوشی بسته شده‌اند دیگر باز نمی‌شوند.", color = Orange, fontSize = 10.sp, modifier = Modifier.padding(top = 6.dp))
            }
        }
        deleting?.let { d ->
            AlertDialog(
                onDismissRequest = { deleting = null },
                title = { Text("حذف دائمی؟") },
                text = { Text("«${d.name}» برای همیشه از بین می‌رود و قابل بازگشت نیست.") },
                confirmButton = { TextButton(onClick = { deleting = null; thread(isDaemon = true) { Vault.deletePermanently(ctx, d) } }) { Text("حذف") } },
                dismissButton = { TextButton(onClick = { deleting = null }) { Text("انصراف") } }
            )
        }
    }
}

// ------------------------------------------------------------------ tab 3: what is protected and what is not
private fun LazyListScope.infoTab() {
    fun section(title: String, body: String, c: Color = Muted) = item {
        Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(18.dp)).background(CardBg).padding(14.dp)) {
            Text(title, color = Color.White, fontWeight = FontWeight.Bold)
            Text(body, color = c, fontSize = 12.sp, modifier = Modifier.padding(top = 4.dp))
        }
    }
    section("رمزنگاری",
        "• فایل‌های قرنطینه: AES-256-GCM، هر مورد با کلید تصادفی خودش، که با یک کلید غیرقابل‌استخراج در Android Keystore بسته می‌شود. تغییر، حذف یا جابه‌جایی بخشی از فایل رمزشده شناسایی می‌شود.\n" +
            "• AES-256 به‌تنهایی در برابر کامپیوتر کوانتومی هم مقاوم است؛ پسا‌کوانتومی برای جایی لازم است که کلید از گوشی بیرون می‌رود.\n" +
            "• خروجی امن (.pqv): ترکیب ML-KEM-768 (FIPS 203) و X25519 با ترکیب‌کنندهٔ توصیهٔ NIST SP 800-227، بعد AES-256-GCM. اگر یکی از دو الگوریتم شکسته شود، دیگری هنوز حفاظت می‌کند. همین رمزنگاری در برابر «ذخیره کن، بعداً باز کن» محافظت می‌کند.")
    section("فایروال برنامه: چه چیزی تضمین می‌شود",
        "• برای برنامهٔ مسدودشده هیچ سوکتی باز نمی‌شود: TCP با reset رد می‌شود، UDP و DNS رها می‌شود، IPv6 اصلاً عبور نمی‌کند و شبکهٔ محلی هم از همین مسیر می‌گذرد.\n" +
            "• اتصال‌های از قبل باز همان لحظه قطع می‌شوند و هر تلاش ثبت می‌شود (گزارش رویدادها).")
    section("چه چیزی تضمین نمی‌شود (محدودیت اندروید)",
        "• فقط وقتی VPN پایش روشن است کار می‌کند. برای اینکه گوشی خودش بدون VPN اینترنت ندهد، «قفل VPN سیستم» را روشن کن.\n" +
            "• اگر VPN دیگری روشن شود، جای Payesh را می‌گیرد. برنامه‌هایی با دسترسی سیستمی یا روت می‌توانند هر VPN را دور بزنند.\n" +
            "• کاری که یک سرویس سیستمی از طرف برنامه انجام می‌دهد (مثل DownloadManager یا Google Play Services) به نام همان سرویس ثبت می‌شود، نه برنامه.\n" +
            "• برنامه هنوز می‌تواند دادهٔ خود را به برنامه‌ها یا سرویس‌های دیگر همین گوشی بدهد که اینترنت دارند. بلوتوث و NFC از این مسیر عبور نمی‌کنند.\n" +
            "• بدون روت یا مدیر دستگاه، تعلیق، غیرفعال‌سازی یا توقف خود برنامه و گرفتن مجوزهایش ممکن نیست؛ فقط می‌توان مسیر سیستم (اطلاعات برنامه، حذف) را باز کرد.", Orange)
    section("سخت‌ترین حالت",
        "برای برنامهٔ مشکوک جدی: اینترنت را قطع کن، «قفل VPN سیستم» را روشن کن، اگر لازم است فایل‌هایش را قرنطینه کن، و در نهایت حذفش کن. برای اطمینان بیشتر از ADB بی‌سیم یا Shizuku، دستور suspend و قطع شبکهٔ سطح سیستم هم قابل استفاده است.")
}
