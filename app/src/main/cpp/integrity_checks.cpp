#include <jni.h>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include "syscall.h"
#include "sha256.h"
#include "expected_hash.h"

// فحص إضافي: هل التطبيق بيشتغل في بيئة استنساخ؟
static int check_virtual_app() {
    char b[8192];
    if (rf("/proc/self/maps", b, sizeof(b)) > 0) {
        // في التطبيقات الافتراضية، الـ APK path بيكون مختلف
        if (strstr(b, "/data/data/com.lbe.parallel") ||
            strstr(b, "/data/data/com.excelliance") ||
            strstr(b, "/data/data/io.va.exposed")) return 1;
    }
    return 0;
}

// فحص إضافي: هل فيه حقن DEX خارجي؟
static int check_foreign_dex() {
    char* b = (char*)malloc(512 * 1024);
    if (!b) return 0;
    if (rf("/proc/self/maps", b, 512 * 1024) <= 0) { free(b); return 0; }
    // البحث عن dex files في مسارات غير متوقعة
    int foreign = 0;
    char* line = b;
    while (*line) {
        char* nl = strchr(line, '\n');
        if (!nl) break;
        if (strstr(line, ".dex") && strstr(line, "/data/")) {
            // استثناء dex التطبيق نفسه (إن وجد)
            if (!strstr(line, "/data/app/") && !strstr(line, "/data/user/")) {
                foreign++;
            }
        }
        line = nl + 1;
    }
    free(b);
    return foreign > 0 ? 1 : 0;
}

// Bit: 1=virtual_app | 2=foreign_dex
extern "C" JNIEXPORT jint JNICALL
Java_com_alaa_shieldlab_Enforcement_nativeIntegrityFlags(JNIEnv*, jobject) {
    int f = 0;
    if (check_virtual_app()) f |= 1;
    if (check_foreign_dex()) f |= 2;
    return f;
}

// فحص إضافي: expected hash مش placeholder
extern "C" JNIEXPORT jint JNICALL
Java_com_alaa_shieldlab_Enforcement_nativeHashReady(JNIEnv*, jobject) {
    return (strcmp(EXPECTED_CERT_SHA256, "INJECT_HERE") != 0) ? 1 : 0;
}
