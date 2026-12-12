"""
Feature vocabulary: the single source of truth for training (Python) and for the phone (Kotlin reads it from the model file).

A feature is "this token occurs (case-insensitively, as raw bytes) in ..."
  - DEX_TOKENS     : any classes*.dex of the APK  (API names, class names, paths, packer/root/C2 markers)
  - MANIFEST_TOKENS: AndroidManifest.xml (permissions, intent actions, manifest attributes), matched as UTF-8 and UTF-16LE
plus NUM_FEATURES derived from the ZIP directory (sizes, counts).
Tokens are plain ASCII/UTF-8, 3..120 bytes (the native scanner ignores patterns over 255 bytes).
Changing any list changes VOCAB_HASH; the collector then starts a new data set (old features no longer fit).
"""
import hashlib
import json

_P = "android.permission."

MANIFEST_TOKENS = [_P + p for p in """
SEND_SMS READ_SMS RECEIVE_SMS RECEIVE_MMS RECEIVE_WAP_PUSH WRITE_SMS BROADCAST_SMS SEND_RESPOND_VIA_MESSAGE
READ_CONTACTS WRITE_CONTACTS GET_ACCOUNTS READ_CALL_LOG WRITE_CALL_LOG PROCESS_OUTGOING_CALLS CALL_PHONE ANSWER_PHONE_CALLS
READ_PHONE_STATE READ_PHONE_NUMBERS READ_PRECISE_PHONE_STATE MODIFY_PHONE_STATE RECORD_AUDIO CAMERA CAPTURE_VIDEO_OUTPUT
ACCESS_FINE_LOCATION ACCESS_COARSE_LOCATION ACCESS_BACKGROUND_LOCATION READ_EXTERNAL_STORAGE WRITE_EXTERNAL_STORAGE
MANAGE_EXTERNAL_STORAGE MOUNT_UNMOUNT_FILESYSTEMS READ_MEDIA_IMAGES READ_MEDIA_VIDEO READ_MEDIA_AUDIO SYSTEM_ALERT_WINDOW
BIND_ACCESSIBILITY_SERVICE BIND_DEVICE_ADMIN BIND_NOTIFICATION_LISTENER_SERVICE BIND_VPN_SERVICE BIND_INPUT_METHOD
BIND_CARRIER_SERVICES BIND_WALLPAPER BIND_JOB_SERVICE REQUEST_INSTALL_PACKAGES DELETE_PACKAGES INSTALL_PACKAGES
PACKAGE_USAGE_STATS QUERY_ALL_PACKAGES RECEIVE_BOOT_COMPLETED WAKE_LOCK DISABLE_KEYGUARD WRITE_SETTINGS WRITE_SECURE_SETTINGS
CHANGE_WIFI_STATE ACCESS_WIFI_STATE CHANGE_NETWORK_STATE ACCESS_NETWORK_STATE INTERNET BLUETOOTH BLUETOOTH_ADMIN
BLUETOOTH_CONNECT BLUETOOTH_SCAN NFC USE_BIOMETRIC USE_FINGERPRINT READ_LOGS KILL_BACKGROUND_PROCESSES REORDER_TASKS
GET_TASKS EXPAND_STATUS_BAR READ_CALENDAR WRITE_CALENDAR BODY_SENSORS ACTIVITY_RECOGNITION SET_WALLPAPER FOREGROUND_SERVICE
FOREGROUND_SERVICE_MEDIA_PROJECTION POST_NOTIFICATIONS USE_FULL_SCREEN_INTENT SCHEDULE_EXACT_ALARM
REQUEST_IGNORE_BATTERY_OPTIMIZATIONS CLEAR_APP_CACHE INSTALL_SHORTCUT CHANGE_CONFIGURATION SET_ALARM VIBRATE
""".split()] + """
android.intent.action.BOOT_COMPLETED
android.intent.action.QUICKBOOT_POWERON
android.intent.action.MY_PACKAGE_REPLACED
android.provider.Telephony.SMS_RECEIVED
android.provider.Telephony.SMS_DELIVER
android.provider.Telephony.WAP_PUSH_DELIVER
android.intent.action.PHONE_STATE
android.intent.action.NEW_OUTGOING_CALL
android.intent.action.PACKAGE_ADDED
android.intent.action.PACKAGE_REMOVED
android.intent.action.USER_PRESENT
android.intent.action.SCREEN_ON
android.net.conn.CONNECTIVITY_CHANGE
android.app.action.DEVICE_ADMIN_ENABLED
android.accessibilityservice.AccessibilityService
android.service.notification.NotificationListenerService
android.intent.category.LAUNCHER
android.intent.category.HOME
android.intent.category.BROWSABLE
android.intent.action.SENDTO
android.intent.action.VIEW
android.service.autofill.AutofillService
android.net.VpnService
android.telephony.action.CARRIER_MESSAGING_CLIENT_SERVICE
debuggable
allowBackup
usesCleartextTraffic
testOnly
persistent
sharedUserId
directBootAware
requestLegacyExternalStorage
excludeFromRecents
taskAffinity
singleInstance
android.hardware.telephony
android.hardware.camera
android.hardware.touchscreen
""".split()

DEX_TOKENS = """
sendTextMessage sendMultipartTextMessage sendDataMessage SmsManager getDefaultSmsPackage Telephony$Sms content://sms content://mms
SMS_RECEIVED getMessageBody getOriginatingAddress getDisplayMessageBody createFromPdu abortBroadcast TelephonyManager getDeviceId
getImei getSubscriberId getSimSerialNumber getLine1Number getNetworkOperator getCellLocation getAllCellInfo getSimOperator
getVoiceMailNumber ITelephony endCall content://call_log content://contacts ContactsContract ACTION_CALL ACTION_DIAL
sendUssdRequest tel: PHONE_STATE NEW_OUTGOING_CALL
AccessibilityService onAccessibilityEvent performGlobalAction AccessibilityNodeInfo AccessibilityEvent ACTION_SET_TEXT
TYPE_APPLICATION_OVERLAY TYPE_SYSTEM_ALERT TYPE_PHONE canDrawOverlays SYSTEM_ALERT_WINDOW TYPE_KEYGUARD
DevicePolicyManager DeviceAdminReceiver lockNow wipeData resetPassword setPasswordQuality isAdminActive removeActiveAdmin
MediaProjection createScreenCaptureIntent getVirtualDisplay createVirtualDisplay AudioRecord MediaRecorder setAudioSource
startRecording takePicture getLastKnownLocation requestLocationUpdates LocationManager
NotificationListenerService onNotificationPosted getActiveNotifications cancelNotification
ClipboardManager getPrimaryClip addPrimaryClipChangedListener setPrimaryClip
UsageStatsManager queryUsageStats getRunningTasks getRunningAppProcesses getRunningServices
REQUEST_INSTALL_PACKAGES PackageInstaller vnd.android.package-archive installPackage deletePackage
setComponentEnabledSetting COMPONENT_ENABLED_STATE_DISABLED getInstalledPackages getInstalledApplications
queryIntentActivities setApplicationEnabledSetting getLaunchIntentForPackage killBackgroundProcesses
DexClassLoader PathClassLoader InMemoryDexClassLoader BaseDexClassLoader dalvik/system/DexFile loadDex openDexFile
getDeclaredMethod getDeclaredField setAccessible java/lang/reflect Class;->forName defineClass
System;->loadLibrary System;->load Runtime;->exec Runtime.getRuntime ProcessBuilder
/system/bin/sh /system/xbin/su /system/bin/su /sbin/su /su/bin/su su -c busybox chmod 777 chmod 755 mount -o remount
pm install pm grant am start am broadcast settings put /proc/self/maps /proc/self/status TracerPid ptrace
isDebuggerConnected android/os/Debug generic_x86 goldfish ro.kernel.qemu ro.hardware ro.product.model
com.noshufou.android.su eu.chainfire.supersu com.topjohnwu.magisk Superuser.apk de.robv.android.xposed xposed frida libfrida substrate
Cipher.getInstance AES/CBC AES/ECB AES/GCM DES/ RSA/ECB SecretKeySpec MessageDigest Base64 GZIPInputStream InflaterInputStream
ZipInputStream javax/crypto KeyGenerator PBEKeySpec doFinal
HttpURLConnection okhttp3 DefaultHttpClient HttpPost java/net/Socket ServerSocket DatagramSocket WebSocket
setJavaScriptEnabled addJavascriptInterface loadUrl evaluateJavascript WebViewClient
/gate.php /panel /api/bot bot_id botid getprop onion ngrok pastebin.com api.telegram.org discord.com/api/webhooks firebaseio.com t.me/
dyndns no-ip duckdns ddns raw.githubusercontent.com bit.ly tinyurl
password passwd login otp verification code bank paypal bitcoin wallet seed phrase mnemonic metamask trustwallet cardnumber cvv iban
GooglePlayProtect play protect com.android.vending com.google.android.gms uninstall
BOOT_COMPLETED QUICKBOOT_POWERON AlarmManager setExactAndAllowWhileIdle JobScheduler startForeground WAKE_LOCK
REQUEST_IGNORE_BATTERY_OPTIMIZATIONS FLAG_ACTIVITY_NEW_TASK moveTaskToFront
AdView InterstitialAd com.google.android.gms.ads startapp applovin unity3d.ads adcolony chartboost vungle mopub inmobi revmob airpush
leadbolt tapjoy mobvista pangle bytedance umeng jpush getui mintegral ironsource InstallReferrer INSTALL_REFERRER affiliate wapclick
libjiagu libDexHelper libsecexe libprotectClass libmobisec libnqshield libegis libbaiduprotect libapkprotect libshella libshellx
qihoo 360protect bangcle ijiami dexprotector DexGuard payload dropper stage2
ransom your files encrypted decrypt lockscreen BTC wallet address
keylog onKey KeyEvent getAccounts AccountManager getAuthToken getExternalStorageDirectory WifiManager getScanResults
getConnectionInfo getConfiguredNetworks BluetoothAdapter getBondedDevices Settings$Secure ANDROID_ID getAdvertisingIdInfo
/data/data/ /sdcard/ /storage/emulated/0 com.whatsapp org.telegram com.facebook.katana com.instagram msgstore.db chatsStorage
Cookies Login Data com.android.chrome /Android/data/
""".split("\n")

# tokens may contain spaces ("su -c"), so the DEX list is one token per whitespace-separated word EXCEPT these multi-word ones
_MULTI = ["su -c", "chmod 777", "chmod 755", "mount -o remount", "pm install", "pm grant", "am start", "am broadcast",
          "settings put", "verification code", "seed phrase", "play protect", "Login Data", "your files", "wallet address"]
_words = []
for _line in DEX_TOKENS:
    _line = _line.strip()
    if not _line:
        continue
    for _m in _MULTI:
        if _m in _line:
            _words.append(_m)
            _line = _line.replace(_m, " ")
    _words.extend(_line.split())
# Persian terms that SMS-stealers / phishing kits put in their UI strings
_words += ["رمز دوم", "رمز یکبار", "بانک", "پیامک", "کارت بانکی", "کد تایید", "شماره کارت"]
DEX_TOKENS = []
for _t in _words:
    if _t not in DEX_TOKENS:
        DEX_TOKENS.append(_t)

NUM_FEATURES = [
    "ln(1+apk_bytes)/20", "ln(1+entries)/10", "min(dex_files,8)/8", "has_lib_so", "ln(1+so_files)/6",
    "embedded_payload(.dex/.jar/.apk outside classes*.dex)", "has_v1_signature", "ln(1+dex_bytes)/20",
]

for _t in DEX_TOKENS + MANIFEST_TOKENS:
    _b = _t.encode("utf-8")
    assert 3 <= len(_b) <= 120, _t
MANIFEST_TOKENS = list(dict.fromkeys(MANIFEST_TOKENS))


def vocab_hash() -> str:
    blob = json.dumps({"d": DEX_TOKENS, "m": MANIFEST_TOKENS, "n": NUM_FEATURES}, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


VOCAB_HASH = vocab_hash()

if __name__ == "__main__":
    print(len(DEX_TOKENS), "dex tokens,", len(MANIFEST_TOKENS), "manifest tokens,", len(NUM_FEATURES), "numeric features, hash", VOCAB_HASH)
