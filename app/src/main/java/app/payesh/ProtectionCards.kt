package app.payesh

import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** Switch for the DNS sinkhole (blocking of malicious domains). */
@Composable
fun BlockCard(ctx: Context) {
    var on by remember { mutableStateOf(Blocker.enabled) }
    val n by Blocker.count.collectAsState()
    val last by Blocker.last.collectAsState()
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(24.dp)).background(CardBg).padding(16.dp)) {
        Row {
            Column(Modifier.weight(1f)) {
                Text("مسدودسازی دامنه‌های مخرب", color = TextColor, fontWeight = FontWeight.Bold)
                Text(
                    "وقتی VPN پایش روشن است، پرسش DNS برای دامنه‌های بدافزار/C2 پایگاه تهدیدها با «دامنه وجود ندارد» پاسخ داده می‌شود و اتصال شکل نمی‌گیرد. " +
                        "برنامه‌ای که خودش DNS را حل می‌کند (DoH داخلی یا IP ثابت) از این راه مسدود نمی‌شود. اگر سایتی اشتباهی بسته شد، این کلید را خاموش کن.",
                    color = Muted, fontSize = 11.sp
                )
            }
            Toggle(on) { on = it; Blocker.setEnabled(ctx, it) }
        }
        if (n > 0) Text("مسدودشده در این نشست: $n" + if (last.isNotEmpty()) " • آخرین: $last" else "", color = Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 6.dp))
    }
}

/** JSON Lines event log for a SIEM / log collector. */
@Composable
fun LogCard(ctx: Context) {
    var msg by remember { mutableStateOf("") }
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(24.dp)).background(CardBg).padding(16.dp)) {
        Text("گزارش رویدادها (JSON Lines)", color = TextColor, fontWeight = FontWeight.Bold)
        Text(
            "همهٔ هشدارها و اعلان‌های آنتی‌ویروس داخل گوشی در یک فایل JSON Lines نگه داشته می‌شوند (حداکثر حدود ۲ مگابایت). " +
                "با دکمهٔ زیر در پوشهٔ Download ذخیره می‌شود تا به SIEM یا ابزار لاگ خودت بدهی. چیزی خودکار ارسال نمی‌شود. " +
                "کنارش فایل دومی (payesh-ml-benign.jsonl) هم نوشته می‌شود: فقط بیت‌های ویژگیِ برنامه‌های «مورد اعتماد» و نصب‌شده از Google Play، برای آموزش مدل؛ بدون نام برنامه و بدون خود فایل.",
            color = Muted, fontSize = 11.sp
        )
        Spacer(Modifier.height(8.dp))
        AvBtn("ذخیره در Download", false, Accent, Modifier.fillMaxWidth()) {
            msg = "در حال ذخیره…"
            kotlin.concurrent.thread(name = "export", isDaemon = true) { msg = EventLog.export(ctx) + "\n" + AvMl.exportBenign(ctx) + "\n" + SecurityReport.export(ctx) }
        }
        if (msg.isNotEmpty()) Text(msg, color = Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 6.dp))
    }
}

/** On-device machine-learning verdict for APKs: mode, model info and manual model update. */
@Composable
fun MlCard(ctx: Context) {
    var mode by remember { mutableStateOf(AvMl.mode(ctx)) }
    var info by remember { mutableStateOf(AvMl.describe(ctx)) }
    val shadow by AvMl.shadowCount.collectAsState()
    val last by AvMl.last.collectAsState()
    val st by AvMl.status.collectAsState()
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(24.dp)).background(CardBg).padding(16.dp)) {
        Text("تحلیل یادگیری ماشین (روی گوشی)", color = TextColor, fontWeight = FontWeight.Bold)
        Text(
            "یک شبکهٔ عصبی کوچک که در GitHub Actions روی نمونه‌های واقعی آموزش می‌بیند، امضا می‌شود و کاملاً آفلاین روی گوشی اجرا می‌شود. " +
                "فقط برای APKهای دانلودشده و برنامه‌های نصب‌شده از خارج Google Play. «سایه» یعنی فقط ثبت در گزارش رویدادها، بدون اثر روی هشدارها. " +
                "«فعال» امتیاز ریسک را بالا می‌برد ولی هیچ‌چیز را خودکار حذف یا مسدود نمی‌کند.",
            color = Muted, fontSize = 11.sp
        )
        Spacer(Modifier.height(8.dp))
        Row {
            AvBtn("خاموش", mode == 0, Accent, Modifier.weight(1f)) { mode = 0; AvMl.setMode(ctx, 0) }
            Spacer(Modifier.padding(horizontal = 3.dp))
            AvBtn("سایه", mode == 1, Accent, Modifier.weight(1f)) { mode = 1; AvMl.setMode(ctx, 1) }
            Spacer(Modifier.padding(horizontal = 3.dp))
            AvBtn("فعال", mode == 2, Accent, Modifier.weight(1f)) { mode = 2; AvMl.setMode(ctx, 2) }
        }
        Text(info, color = Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 8.dp))
        if (shadow > 0 || last.isNotEmpty()) Text("بررسی‌شده در این نشست: $shadow" + if (last.isNotEmpty()) " • آخرین: $last" else "", color = Muted, fontSize = 11.sp)
        Spacer(Modifier.height(6.dp))
        AvBtn("دریافت / به‌روزرسانی مدل", false, Accent, Modifier.fillMaxWidth()) {
            AvMl.status.value = "در حال دریافت…"
            kotlin.concurrent.thread(name = "ml-update", isDaemon = true) { AvMl.updateNow(ctx); info = AvMl.describe(ctx) }
        }
        if (st.isNotEmpty()) Text(st, color = Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 6.dp))
    }
}
