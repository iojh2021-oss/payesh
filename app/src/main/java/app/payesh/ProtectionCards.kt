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
                Text("مسدودسازی دامنه‌های مخرب", color = Color.White, fontWeight = FontWeight.Bold)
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
        Text("گزارش رویدادها (JSON Lines)", color = Color.White, fontWeight = FontWeight.Bold)
        Text(
            "همهٔ هشدارها و اعلان‌های آنتی‌ویروس داخل گوشی در یک فایل JSON Lines نگه داشته می‌شوند (حداکثر حدود ۲ مگابایت). " +
                "با دکمهٔ زیر در پوشهٔ Download ذخیره می‌شود تا به SIEM یا ابزار لاگ خودت بدهی. چیزی خودکار ارسال نمی‌شود.",
            color = Muted, fontSize = 11.sp
        )
        Spacer(Modifier.height(8.dp))
        AvBtn("ذخیره در Download", false, Accent, Modifier.fillMaxWidth()) { msg = EventLog.export(ctx) }
        if (msg.isNotEmpty()) Text(msg, color = Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 6.dp))
    }
}
