#include <jni.h>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <unistd.h>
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

// 1. Sensor anomaly (مسار محسّن)
static int check_sensor_noise() {
    // فحص مسارات المستشعرات الصحيحة
    const char* paths[] = {
        "/sys/class/sensors/accelerometer/name",
        "/sys/bus/iio/devices/iio:device0/name",
        "/sys/class/sensors/accelerometer/device/name",
    };
    for (auto p : paths) {
        char b[256];
        if (rf(p, b, sizeof(b)) > 0) {
            if (strstr(b, "Goldfish") || strstr(b, "Emulator") ||
                strstr(b, "qemu")) return 1;
        }
    }
    return 0;
}

// 2. OverlayFS
static int check_overlayfs() {
    char b[16384];
    if (rf("/proc/mounts", b, sizeof(b)) > 0) {
        if (strstr(b, "overlay") && strstr(b, "/system")) return 1;
    }
    if (rf("/proc/self/mountinfo", b, sizeof(b)) > 0) {
        if (strstr(b, "overlay")) return 1;
    }
    return 0;
}

// 3. Suspicious native (placeholder - ننفذه في Kotlin)
static int check_suspicious_native() { return 0; }

extern "C" JNIEXPORT jint JNICALL
Java_com_alaa_shieldlab_Enforcement_nativeVigilFlags(JNIEnv*, jobject) {
    int f = 0;
    if (check_sensor_noise())      f |= 1;
    if (check_overlayfs())         f |= 2;
    if (check_suspicious_native()) f |= 4;
    return f;
}
