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
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.concurrent.thread

/**
 * VirusTotal cloud check. Only the SHA-256 of a file/app is sent (never the file). The API key is entered here and sealed
 * in the Android Keystore; it is deliberately not built into the public APK.
 */
@Composable
fun VtCard(ctx: Context) {
    var on by remember { mutableStateOf(AvPrefs.vtEnabled(ctx)) }
    var key by remember { mutableStateOf(AvPrefs.vtKey(ctx)) }
    var msg by remember { mutableStateOf("") }
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(24.dp)).background(CardBg).padding(16.dp)) {
        Row {
            Column(Modifier.weight(1f)) {
                Text("بررسی ابری VirusTotal", color = Color.White, fontWeight = FontWeight.Bold)
                Text(
                    "اختیاری و پیش‌فرض خاموش. فقط هش SHA-256 برنامه‌ها و فایل‌های اجرایی (APK و …) پرسیده می‌شود؛ خود فایل هرگز آپلود نمی‌شود. " +
                        "کلید رایگان ۴ پرسش در دقیقه و ۵۰۰ در روز اجازه می‌دهد؛ برنامه خودش فاصله می‌گذارد.",
                    color = Muted, fontSize = 11.sp
                )
            }
            Toggle(on) { on = it; AvPrefs.setVt(ctx, it, key.trim()) }
        }
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
            key, { key = it }, label = { Text("کلید API در VirusTotal") }, singleLine = true,
            visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))
        AvBtn("ذخیره", true, Accent, Modifier.fillMaxWidth()) {
            AvPrefs.setVt(ctx, on, key.trim()); msg = "ذخیره شد"
        }
        AvBtn("آزمایش کلید", false, Accent, Modifier.fillMaxWidth().padding(top = 6.dp)) {
            val k = key.trim()
            AvPrefs.setVt(ctx, on, k)
            if (k.isEmpty()) { msg = "اول کلید را وارد کن"; return@AvBtn }
            msg = "در حال آزمایش…"
            thread(name = "vt-test", isDaemon = true) {
                msg = try {
                    val r = Vt.lookup(ctx, k, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", fresh = true)
                    "کلید معتبر است (فایل تست EICAR: ${r.mal} موتور تشخیص دادند)"
                } catch (e: VtError) {
                    when (e.code) { 401, 403 -> "کلید نامعتبر است"; 429 -> "سهمیه تمام شده؛ کمی بعد دوباره امتحان کن"; else -> "خطای VirusTotal (${e.code})" }
                } catch (e: Exception) {
                    "اتصال ناموفق: " + e.javaClass.simpleName
                }
            }
        }
        val err = AvCloud.lastError
        val shown = if (msg.isNotEmpty()) msg else err
        if (shown.isNotEmpty()) Text(shown, color = Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 6.dp))
    }
}
