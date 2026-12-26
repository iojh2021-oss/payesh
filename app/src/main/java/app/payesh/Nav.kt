package app.payesh

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/* Pages: 0 live, 1 history, 2 system stats, 3 cleaner, 4 home, 5 monitor, 6 protection, 7 network inspector, 8 settings. */

@Composable
private fun Chip(t: String, sel: Boolean, m: Modifier, onClick: () -> Unit) {
    Box(m.clip(RoundedCornerShape(20.dp)).background(if (sel) Accent else CardBg).clickable(onClick = onClick).padding(vertical = 12.dp, horizontal = 16.dp), contentAlignment = Alignment.Center) {
        Text(t, fontSize = 13.sp, fontWeight = FontWeight.Bold, color = if (sel) OnAccent else Muted)
    }
}

/** Sub-sections of the current bottom-bar group (every screen already calls this at its top). */
@Composable
fun PageSwitch(page: Int, onPage: (Int) -> Unit) {
    val tabs = when (page) {
        0, 1, 7 -> listOf(0 to "ترافیک زنده", 1 to "تاریخچه", 7 to "بازرس شبکه")
        5, 2, 3 -> listOf(5 to "مانیتور", 2 to "آمار سیستم", 3 to "پاک‌سازی")
        4 -> listOf(8 to "تنظیمات")
        8 -> listOf(4 to "بازگشت به خانه")
        else -> emptyList()
    }
    if (tabs.isNotEmpty()) Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp, Alignment.Start)) {
        for ((p, t) in tabs) Chip(t, page == p, if (tabs.size > 1) Modifier.weight(1f) else Modifier) { onPage(p) }
    }
}

@Composable
fun PayeshNavBar(page: Int, onPage: (Int) -> Unit) {
    val group = when (page) { 0, 1, 7 -> 0; 5, 2, 3 -> 5; 8 -> 4; else -> page }
    Row(Modifier.fillMaxWidth().background(Color(0xFF12140F)).padding(8.dp)) {
        for ((p, t) in listOf(4 to "خانه", 6 to "محافظت", 0 to "شبکه", 5 to "ابزار")) {
            Column(Modifier.weight(1f).clickable { onPage(p) }.padding(vertical = 8.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Box(Modifier.width(48.dp).height(6.dp).clip(RoundedCornerShape(3.dp)).background(if (group == p) Accent else Color(0xFF2A2E25)))
                Spacer(Modifier.height(6.dp))
                Text(t, fontSize = 12.sp, color = if (group == p) Color.White else Muted)
            }
        }
    }
}
