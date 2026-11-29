# Keep native bindings فقط
-keepclasseswithmembernames class * { native <methods>; }
-keep class com.alaa.shieldlab.Enforcement { <init>; native <methods>; }
-keep class com.alaa.shieldlab.ShieldApplication { *; }
-keep class com.alaa.shieldlab.MainActivity { *; }
-keep class com.alaa.shieldlab.SignatureBridge { *; }
-keep class com.alaa.shieldlab.AppContextHolder { *; }

# منع تسريب معلومات stack trace
-renamesourcefileattribute SourceFile
-keepattributes !SourceFile,!LineNumberTable

# Obfuscate كل ما هو آخر
-repackageclasses 'a'
-allowaccessmodification
