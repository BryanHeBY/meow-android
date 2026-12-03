package io.github.bryanheby.meowz.android.bg

import io.github.bryanheby.meowz.android.core.MeowzAndroidCore
import io.github.bryanheby.meowz.android.core.ZeroTierNative
import io.github.bryanheby.meowz.android.repo.OverlaySettingsRepository

internal object OverlayPlatform {
    fun hasActiveNetwork() = OverlaySettingsRepository().hasActiveNetwork()
    fun configText(): String? = OverlaySettingsRepository.directory.resolve("settings.json")
        .takeIf { it.isFile }?.readText()
    fun rootPath() = OverlaySettingsRepository.directory.absolutePath
    fun apply(config: String): Int {
        MeowzAndroidCore.ensureLoaded()
        return ZeroTierNative.nativeApplyZeroTier(rootPath(), config)
    }
    fun setProxyForwarding(enabled: Boolean): Int {
        MeowzAndroidCore.ensureLoaded()
        return ZeroTierNative.nativeSetProxyForwarding(enabled)
    }
}
