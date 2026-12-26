package app.payesh

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay

/** Opening logo: the black-and-tan guard dog catches a green alien. Tap to skip. */
@Composable
fun SplashScreen(done: () -> Unit) {
    val fly = remember { Animatable(0f) }    // alien flies into the mouth
    val bite = remember { Animatable(0f) }   // 0 = jaw open, 1 = shut
    val gulp = remember { Animatable(0f) }   // alien is squeezed by the bite
    LaunchedEffect(Unit) {
        delay(200)
        fly.animateTo(1f, tween(700))
        bite.animateTo(1f, tween(140))
        gulp.animateTo(1f, tween(220))
        repeat(2) {
            bite.animateTo(.5f, tween(120))
            bite.animateTo(1f, tween(120))
        }
        delay(600)
        done()
    }
    Column(
        Modifier.fillMaxSize().background(Bg).clickable { done() },
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Box(Modifier.size(280.dp).background(Color(0xFFD9C3B4), CircleShape), contentAlignment = Alignment.Center) {
            Box(Modifier.size(250.dp)) {
                val jaw = Modifier.fillMaxSize().offset(y = (22 * (1f - bite.value)).dp)
                Image(painterResource(R.drawable.logo_mouth), null, jaw)
                Image(
                    painterResource(R.drawable.logo_alien), null,
                    Modifier.fillMaxSize().graphicsLayer {
                        val p = fly.value
                        translationX = (1f - p) * size.width
                        translationY = (1f - p) * size.height * .25f
                        rotationZ = (1f - p) * 220f
                        scaleX = 1f + gulp.value * .08f
                        scaleY = 1f - gulp.value * .18f
                    }
                )
                Image(painterResource(R.drawable.logo_teeth), null, jaw)
                Image(painterResource(R.drawable.logo_head), null, Modifier.fillMaxSize())
            }
        }
        Text("پایش", color = Accent, fontSize = 40.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 24.dp))
    }
}
