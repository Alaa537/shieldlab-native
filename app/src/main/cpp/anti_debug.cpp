#include <jni.h>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <sys/ptrace.h>
#include <sys/prctl.h>
#include <sys/wait.h>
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

// 1. TracerPid (ptrace / debugger)
static int check_tracer_pid() {
    char b[4096];
    if (rf("/proc/self/status", b, sizeof(b)) > 0) {
        const char* p = strstr(b, "TracerPid:");
        if (p && atoi(p + 10) != 0) return 1;
    }
    return 0;
}

// 2. Frida detection - محدّث
static int check_frida() {
    // (أ) فحص /proc/net/tcp و tcp6 (منافذ Frida الافتراضية + شائعة)
    char b[65536];
    if (rf("/proc/net/tcp", b, sizeof(b)) > 0) {
        // 27042 = 0x69A2, 27043 = 0x69A3, 1234 = 0x04D2, 8888 = 0x22B8
        const char* ports[] = {":69A2 ", ":69A3 ", ":04D2 ", ":22B8 ", ":1F90 "};
        for (auto p : ports) if (strstr(b, p)) return 1;
    }
    if (rf("/proc/net/tcp6", b, sizeof(b)) > 0) {
        const char* ports[] = {":69A2 ", ":69A3 ", ":04D2 ", ":22B8 ", ":1F90 "};
        for (auto p : ports) if (strstr(b, p)) return 1;
    }

    // (ب) فحص /proc/net/unix لـ sockets
    if (rf("/proc/net/unix", b, sizeof(b)) > 0) {
        if (strstr(b, "frida") || strstr(b, "gum-js-loop") ||
            strstr(b, "gmain") || strstr(b, "linjector")) return 1;
    }

    // (ج) فحص /proc/self/maps بحثاً عن مكتبات frida
    char* m = (char*)malloc(1024 * 1024);
    if (m) {
        if (rf("/proc/self/maps", m, 1024 * 1024) > 0) {
            const char* libs[] = {"frida", "gum-js", "gum-js-loop", "gmain",
                                  "pool-frida", "linjector", "libfrida"};
            for (auto l : libs) if (strstr(m, l)) { free(m); return 1; }
        }
        free(m);
    }

    // (د) فحص /proc/self/task/*/comm (أقوى إشارة)[reference:2]
    DIR* d = opendir("/proc/self/task");
    if (d) {
        struct dirent* e;
        while ((e = readdir(d)) != nullptr) {
            if (e->d_name[0] == '.') continue;
            char comm[256];
            snprintf(comm, sizeof(comm), "/proc/self/task/%s/comm", e->d_name);
            char tb[64];
            if (rf(comm, tb, sizeof(tb)) > 0) {
                if (strstr(tb, "gum-js-loop") || strstr(tb, "gmain") ||
                    strstr(tb, "pool-frida") || strstr(tb, "gdbus")) {
                    closedir(d);
                    return 1;
                }
            }
        }
        closedir(d);
    }
    return 0;
}

// 3. Root detection - محسّن مع محاولة su
static int check_root() {
    // (أ) مسارات معروفة
    const char* ps[] = {
        "/sbin/su", "/system/bin/su", "/system/xbin/su",
        "/data/local/xbin/su", "/data/local/bin/su", "/data/local/su",
        "/data/adb/magisk", "/data/adb/modules", "/dev/magisk",
        "/sbin/.magisk", "/system/app/Superuser.apk",
        "/system/app/SuperSU.apk", "/system/xbin/daemonsu"
    };
    for (auto p : ps) {
        long fd = sc_openat(AT_FDCWD_, p, O_RDONLY_, 0);
        if (fd >= 0) { sc_close((int)fd); return 1; }
    }
    // (ب) محاولة تنفيذ su
    pid_t pid = fork();
    if (pid == 0) {
        execl("/system/xbin/su", "su", "-c", "id", (char*)nullptr);
        execl("/system/bin/su", "su", "-c", "id", (char*)nullptr);
        _exit(0);
    } else if (pid > 0) {
        int status = 0;
        waitpid(pid, &status, 0);
        if (WIFEXITED(status) && WEXITSTATUS(status) == 0) return 1;
    }
    return 0;
}

// 4. Emulator check
static int check_emulator() {
    char b[4096];
    if (rf("/proc/cpuinfo", b, sizeof(b)) > 0 &&
        (strstr(b, "goldfish") || strstr(b, "ranchu"))) return 1;
    if (rf("/system/build.prop", b, sizeof(b)) > 0 &&
        (strstr(b, "ro.kernel.qemu=1") || strstr(b, "ro.boot.qemu=1"))) return 1;
    return 0;
}

// 5. SELinux
static int check_selinux_status() {
    char b[256];
    if (rf("/sys/fs/selinux/enforce", b, sizeof(b)) > 0) {
        if (b[0] == '0') return 1; // Permissive
    }
    return 0;
}

// 6. Suspicious libraries
static int check_suspicious_libraries() {
    char* b = (char*)malloc(1024 * 1024);
    if (!b) return 0;
    if (rf("/proc/self/maps", b, 1024 * 1024) <= 0) { free(b); return 0; }
    const char* suspicious[] = {
        "libfrida", "libxposed", "libsubstrate", "libhook",
        "libriru", "libzygisk", "libmagisk", "libedxposed",
        "liblspd", "libepic", "libpine"
    };
    for (auto s : suspicious) {
        if (strstr(b, s)) { free(b); return 1; }
    }
    free(b);
    return 0;
}

// 7. Anti-debug: ptrace(PTRACE_TRACEME) في JNI_OnLoad
//    يمنع أي debugger يعمل attach بعد كده
static void harden_process() {
    ptrace(PTRACE_TRACEME, 0, 1, 0);
    prctl(PR_SET_DUMPABLE, 0);
    prctl(PR_SET_NAME, "shield-native", 0, 0, 0);
}

// Bit 0: tracer | 1: frida | 2: root | 3: emulator | 4: selinux | 5: suspicious_lib
extern "C" JNIEXPORT jint JNICALL
Java_com_alaa_shieldlab_Enforcement_nativeEnvFlags(JNIEnv*, jobject) {
    int f = 0;
    if (check_tracer_pid())          f |= 1;
    if (check_frida())               f |= 2;
    if (check_root())                f |= 4;
    if (check_emulator())            f |= 8;
    if (check_selinux_status())      f |= 16;
    if (check_suspicious_libraries()) f |= 32;
    return f;
}

extern "C" JNIEXPORT void JNICALL
Java_com_alaa_shieldlab_Enforcement_nativeHarden(JNIEnv*, jobject) {
    harden_process();
}

extern "C" JNIEXPORT void JNICALL
Java_com_alaa_shieldlab_Enforcement_nativeKill(JNIEnv*, jobject) {
    // direct syscall kill(getpid(), SIGKILL) على aarch64
    // NR_kill = 129, SIGKILL = 9
    register long x8 __asm__("x8") = 129;
    register long x0 __asm__("x0") = (long)getpid();
    register long x1 __asm__("x1") = 9;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
    // exit_group(1) لو kill فشلت
    x8 = 94; x0 = 1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
}
