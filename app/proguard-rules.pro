# JNI: the Rust library looks these up by name
-keepclasseswithmembernames class * { native <methods>; }
-keep class app.payesh.NativeEngine { *; }

# Bouncy Castle is reached by reflection (MlDsa.kt) and Conscrypt is used as the TLS provider
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**
-keep class org.conscrypt.** { *; }
-dontwarn org.conscrypt.**
-dontwarn javax.naming.**
-dontwarn org.openjsse.**

# BroadcastReceivers / services are referenced from the manifest
-keep class app.payesh.*Receiver { *; }
-keep class app.payesh.*Service { *; }
