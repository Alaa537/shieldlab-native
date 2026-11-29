package com.alaa.shieldlab

import android.content.Context

object Enforcement {
    val loadError: String? = try { System.loadLibrary("shieldlab"); null }
        catch (t: Throwable) { "${t::class.java.simpleName}: ${t.message}" }

    fun available(): Boolean = loadError == null

    external fun nativeCertHash(apkPath: String): String
    external fun nativeEnforceCert(apkPath: String): Int
    external fun nativeExpectedHash(): String
    external fun nativeDiagnostic(apkPath: String): String
    external fun nativeApkHash(apkPath: String): String
    external fun nativeEnvFlags(): Int
    external fun nativeExtraFlags(pkgName: String): Int
    external fun nativeDeepEmulatorFlags(): Int
    external fun nativeVigilFlags(): Int
    external fun nativeIntegrityFlags(): Int
    external fun nativeHashReady(): Int
    external fun nativeHarden()
    external fun nativeKill()

    fun envReport(): Map<String, Boolean> {
        if (!available()) return emptyMap()
        val f = try { nativeEnvFlags() } catch (_: Throwable) { 0 }
        return mapOf(
            "debugger" to ((f and 1) != 0),
            "frida"    to ((f and 2) != 0),
            "root"     to ((f and 4) != 0),
            "emulator" to ((f and 8) != 0),
            "selinux_permissive" to ((f and 16) != 0),
            "suspicious_lib" to ((f and 32) != 0),
        )
    }

    fun vigilReport(): Map<String, Boolean> {
        if (!available()) return emptyMap()
        val f = try { nativeVigilFlags() } catch (_: Throwable) { 0 }
        val hotnessLeak = checkArtMethodHotness()
        val clonerPkg = checkInstalledClonerPackages(AppContextHolder.ctx)
        return mapOf(
            "sensor_anomaly" to ((f and 1) != 0),
            "overlayfs"      to ((f and 2) != 0),
            "suspicious_native" to ((f and 4) != 0),
            "hotness_leak"   to hotnessLeak,
            "cloner_pkg"     to clonerPkg,
        )
    }

    fun integrityReport(): Map<String, Boolean> {
        if (!available()) return emptyMap()
        val f = try { nativeIntegrityFlags() } catch (_: Throwable) { 0 }
        return mapOf(
            "virtual_app" to ((f and 1) != 0),
            "foreign_dex" to ((f and 2) != 0),
        )
    }

    fun extraReport(ctx: Context): Map<String, Boolean> {
        if (!available()) return emptyMap()
        val f = try { nativeExtraFlags(ctx.packageName) } catch (_: Throwable) { 0 }
        return mapOf(
            "rwxp" to ((f and 1) != 0),
            "clone" to ((f and 2) != 0),
            "emulator_hard" to ((f and 4) != 0),
            "debug_port" to ((f and 8) != 0),
        )
    }

    fun deepEmulatorReport(): Map<String, Boolean> {
        if (!available()) return emptyMap()
        val f = try { nativeDeepEmulatorFlags() } catch (_: Throwable) { 0 }
        return mapOf(
            "qemu_artifacts" to ((f and 1) != 0),
            "arm_translation" to ((f and 2) != 0),
            "native_bridge" to ((f and 4) != 0),
            "build_props" to ((f and 8) != 0),
            "shared_folder" to ((f and 16) != 0),
            "qemu_kernel" to ((f and 32) != 0),
        )
    }

    // فحص مبسط لـ ArtMethod hotness (placeholder - يمكن تطويره)
    private fun checkArtMethodHotness(): Boolean = false

    // فحص حزم الاستنساخ باستخدام PackageManager
    private fun checkInstalledClonerPackages(ctx: Context?): Boolean {
        if (ctx == null) return false
        val cloners = listOf(
            "com.lbe.parallel.intl", "com.parallel.space.lite",
            "com.excelliance.multiaccounts", "io.va.exposed"
        )
        return cloners.any {
            runCatching { ctx.packageManager.getPackageInfo(it, 0) }.isSuccess
        }
    }
}

// Holder بسيط للـ Context عشان نقدر نستخدمه في Enforcement
object AppContextHolder {
    var ctx: Context? = null
}
