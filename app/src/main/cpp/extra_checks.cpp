#include <jni.h>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include "syscall.h"

static int rf(const char* path, char* buf, size_t max) {
    long fd = sc_openat(AT_FDCWD_, path, O_RDONLY_, 0);
    if (fd < 0) return -1;
    long n = sc_read((int)fd, buf, max - 1);
    sc_close((int)fd);
    if (n < 0) return -1;
    buf[n] = 0;
    return (int)n;
}

// 1) rwxp segments (Frida indicators)
static int check_rwxp() {
    char* buf = (char*)malloc(1024 * 1024);
    if (!buf) return 0;
    if (rf("/proc/self/maps", buf, 1024 * 1024) <= 0) { free(buf); return 0; }
    int rwxp_count = 0, jit_count = 0;
    char* line = buf;
    while (*line) {
        char* nl = strchr(line, '\n');
        if (!nl) break;
        char* sp = strchr(line, ' ');
        if (sp && sp[1] == 'r' && sp[2] == 'w' && sp[3] == 'x' && sp[4] == 'p') {
            rwxp_count++;
            if (strstr(line, "[jit") || strstr(line, "[anon:jit")) jit_count++;
        }
        line = nl + 1;
    }
    free(buf);
    return (rwxp_count - jit_count) > 2 ? 1 : 0;
}

// 2) App cloning
static int check_clone(const char* myPkg) {
    char* buf = (char*)malloc(1024 * 1024);
    if (!buf) return 0;
    if (rf("/proc/self/maps", buf, 1024 * 1024) <= 0) { free(buf); return 0; }
    int foreign = 0;
    char* line = buf;
    while (*line) {
        char* nl = strchr(line, '\n');
        if (!nl) break;
        if (strstr(line, "/data/app/") && strstr(line, ".apk")) {
            if (myPkg && !strstr(line, myPkg)) foreign++;
        }
        line = nl + 1;
    }
    free(buf);
    return foreign > 0 ? 1 : 0;
}

// 3) Emulator hard signals
static int check_emulator_hard() {
    char b[8192];
    if (rf("/sys/class/power_supply/battery/temp", b, sizeof(b)) > 0) {
        if (atoi(b) == 0) return 1;
    }
    if (rf("/sys/class/power_supply/battery/voltage_now", b, sizeof(b)) > 0) {
        if (atoi(b) == 0) return 1;
    }
    // GL renderer check (من /proc/cpuinfo مش كافي، بس بنستخدمه كإشارة)
    char* gl = (char*)malloc(64 * 1024);
    if (gl) {
        if (rf("/proc/cpuinfo", gl, 64 * 1024) > 0) {
            if (strstr(gl, "swiftshader") || strstr(gl, "android emulator") ||
                strstr(gl, "bluestacks") || strstr(gl, "genymotion")) {
                free(gl); return 1;
            }
        }
        free(gl);
    }
    return 0;
}

// 4) Debug port 5555
static int check_debug_flag() {
    char b[65536];
    if (rf("/proc/net/tcp", b, sizeof(b)) > 0 && strstr(b, ":15B3 ")) return 1;
    return 0;
}

extern "C" JNIEXPORT jint JNICALL
Java_com_alaa_shieldlab_Enforcement_nativeExtraFlags(JNIEnv* env, jobject, jstring pkgName) {
    int f = 0;
    if (check_rwxp()) f |= 1;
    const char* p = nullptr;
    if (pkgName) p = env->GetStringUTFChars(pkgName, nullptr);
    if (check_clone(p)) f |= 2;
    if (p) env->ReleaseStringUTFChars(pkgName, p);
    if (check_emulator_hard()) f |= 4;
    if (check_debug_flag()) f |= 8;
    return f;
}
