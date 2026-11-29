# Keep native bindings — يمنع R8 من إعادة تسمية native methods
-keepclasseswithmembernames class * { native <methods>; }

# Keep الفئات الأساسية — أسماء كاملة مطلوبة لـ JNI binding + Manifest
-keep class com.alaa.shieldlab.Enforcement { *; }
-keep class com.alaa.shieldlab.ShieldApplication { *; }
-keep class com.alaa.shieldlab.MainActivity { *; }
-keep class com.alaa.shieldlab.SignatureBridge { *; }
-keep class com.alaa.shieldlab.AppContextHolder { *; }

# منع تسريب معلومات stack trace
-renamesourcefileattribute SourceFile
-keepattributes !SourceFile,!LineNumberTable

# Obfuscate باقي الكود
-repackageclasses 'a'
-allowaccessmodification
