package io.github.madeye.meow.ui.screens.overrideconfig

internal enum class DnsInterceptionChoice(val overrideValue: Boolean?) {
    Inherit(null), On(true), Off(false),
}

internal fun selectedDnsInterceptionChoice(value: Boolean?): DnsInterceptionChoice =
    when (value) {
        false -> DnsInterceptionChoice.Off
        true -> DnsInterceptionChoice.On
        null -> DnsInterceptionChoice.Inherit
    }
