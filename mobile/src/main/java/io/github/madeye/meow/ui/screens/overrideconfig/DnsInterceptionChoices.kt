package io.github.madeye.meow.ui.screens.overrideconfig

internal enum class DnsInterceptionChoice(val overrideValue: Boolean?) {
    Inherit(null), On(true), Off(false),
}

internal fun dnsInterceptionChoices(global: Boolean): List<DnsInterceptionChoice> =
    if (global) listOf(DnsInterceptionChoice.On, DnsInterceptionChoice.Off) else DnsInterceptionChoice.entries

internal fun selectedDnsInterceptionChoice(global: Boolean, value: Boolean?): DnsInterceptionChoice =
    when (value) {
        false -> DnsInterceptionChoice.Off
        true -> DnsInterceptionChoice.On
        null -> if (global) DnsInterceptionChoice.On else DnsInterceptionChoice.Inherit
    }
