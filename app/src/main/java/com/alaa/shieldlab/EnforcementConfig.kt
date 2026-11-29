package com.alaa.shieldlab

object EnforcementConfig {
    enum class Mode { DIAGNOSE, KILL }
    val MODE: Mode = Mode.KILL

    const val CHECK_CERT     = true
    const val CHECK_DEBUGGER = true
    const val CHECK_FRIDA    = true
    const val CHECK_RWXP     = true
    const val CHECK_XPOSED   = true
    const val CHECK_SENSOR_ANOMALY = true
    const val CHECK_OVERLAYFS      = true
    const val CHECK_CLONER_PKG     = true
    const val CHECK_QEMU_ARTIFACTS = true
    const val CHECK_ARM_TRANSLATION = true
    const val CHECK_NATIVE_BRIDGE  = true
    const val CHECK_BUILD_PROPS    = true

    // Optional
    const val CHECK_ROOT = false
    const val CHECK_EMULATOR = false
}
