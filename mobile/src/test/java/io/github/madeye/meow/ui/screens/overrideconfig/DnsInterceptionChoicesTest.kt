package io.github.madeye.meow.ui.screens.overrideconfig

import org.junit.Assert.assertEquals
import org.junit.Test

class DnsInterceptionChoicesTest {
    @Test
    fun globalDefaultAndExplicitOnUseTheSameChoiceWithoutAnInheritOption() {
        assertEquals(listOf(DnsInterceptionChoice.On, DnsInterceptionChoice.Off), dnsInterceptionChoices(global = true))
        assertEquals(DnsInterceptionChoice.On, selectedDnsInterceptionChoice(global = true, value = null))
        assertEquals(DnsInterceptionChoice.On, selectedDnsInterceptionChoice(global = true, value = true))
        assertEquals(DnsInterceptionChoice.Off, selectedDnsInterceptionChoice(global = true, value = false))
        assertEquals(true, DnsInterceptionChoice.On.overrideValue)
        assertEquals(false, DnsInterceptionChoice.Off.overrideValue)
    }

    @Test
    fun subscriptionKeepsInheritAndBothExplicitOverrides() {
        assertEquals(
            listOf(DnsInterceptionChoice.Inherit, DnsInterceptionChoice.On, DnsInterceptionChoice.Off),
            dnsInterceptionChoices(global = false),
        )
        assertEquals(DnsInterceptionChoice.Inherit, selectedDnsInterceptionChoice(global = false, value = null))
        assertEquals(DnsInterceptionChoice.On, selectedDnsInterceptionChoice(global = false, value = true))
        assertEquals(DnsInterceptionChoice.Off, selectedDnsInterceptionChoice(global = false, value = false))
        assertEquals(null, DnsInterceptionChoice.Inherit.overrideValue)
    }
}
