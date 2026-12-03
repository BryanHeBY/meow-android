package io.github.bryanheby.meowz.android.ui.screens.overrideconfig

import org.junit.Assert.assertEquals
import org.junit.Test

class DnsInterceptionChoicesTest {
    @Test
    fun subscriptionKeepsInheritAndBothExplicitOverrides() {
        assertEquals(
            listOf(DnsInterceptionChoice.Inherit, DnsInterceptionChoice.On, DnsInterceptionChoice.Off),
            DnsInterceptionChoice.entries,
        )
        assertEquals(DnsInterceptionChoice.Inherit, selectedDnsInterceptionChoice(null))
        assertEquals(DnsInterceptionChoice.On, selectedDnsInterceptionChoice(true))
        assertEquals(DnsInterceptionChoice.Off, selectedDnsInterceptionChoice(false))
        assertEquals(null, DnsInterceptionChoice.Inherit.overrideValue)
    }
}
