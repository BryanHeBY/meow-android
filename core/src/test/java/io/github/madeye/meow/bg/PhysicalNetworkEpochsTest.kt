package io.github.madeye.meow.bg

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PhysicalNetworkEpochsTest {
    private fun links(
        servers: List<String> = listOf("192.0.2.53"),
        gateway: String = "192.0.2.1",
        privateActive: Boolean = false,
    ) = UnderlayLinks(
        UnderlayLinks.Egress("test", setOf("192.0.2.4/24"), setOf("default via $gateway")),
        UnderlayLinks.Dns(servers, privateActive, null, null),
    )

    @Test
    fun dnsOnlyChangesRejectLateRepliesWithoutReplacingEgress() {
        val observed = PhysicalNetworkEpochs<String>()
        assertEquals(UnderlayChange.Initial, observed.select("wifi"))
        assertEquals(UnderlayChange.Unchanged, observed.update("wifi", links()))
        val before = requireNotNull(observed.current)

        assertEquals(UnderlayChange.DnsOnly, observed.update("wifi", links(servers = emptyList())))
        val empty = requireNotNull(observed.current)
        assertFalse(observed.isCurrent(before))
        assertEquals(before.egressEpoch, empty.egressEpoch)
        assertEquals(UnderlayChange.Unchanged, observed.update("wifi", links(servers = emptyList())))
        assertTrue(observed.isCurrent(empty))

        assertEquals(UnderlayChange.DnsOnly, observed.update("wifi", links(privateActive = true)))
        assertFalse(observed.isCurrent(empty))
        assertEquals(before.egressEpoch, requireNotNull(observed.current).egressEpoch)
    }

    @Test
    fun sameHandleRouteChangeAndLossInvalidateEgress() {
        val observed = PhysicalNetworkEpochs<String>()
        observed.select("wifi")
        observed.update("wifi", links())
        val before = requireNotNull(observed.current)
        assertEquals(UnderlayChange.Egress, observed.update("wifi", links(gateway = "192.0.2.2")))
        val changed = requireNotNull(observed.current)
        assertFalse(observed.isCurrent(before))
        assertTrue(changed.egressEpoch > before.egressEpoch)
        assertEquals(UnderlayChange.Lost, observed.select(null))
        assertNull(observed.current)
        assertEquals(UnderlayChange.Unchanged, observed.update("wifi", links()))
        assertEquals(UnderlayChange.Egress, observed.select("wifi"))
        assertFalse(observed.isCurrent(changed))
    }

    @Test
    fun anotherHandleAndAnotherRunNeverAcceptStaleResults() {
        val oldRun = PhysicalNetworkEpochs<String>()
        oldRun.select("a")
        val first = requireNotNull(oldRun.current)
        oldRun.selecting("b")
        assertNull(oldRun.current)
        assertFalse(oldRun.isCurrent(first))
        assertEquals(UnderlayChange.Unchanged, oldRun.update("a", links()))
        oldRun.select("b")
        val next = requireNotNull(oldRun.current)
        assertEquals(UnderlayChange.Unchanged, oldRun.update("a", links()))
        assertTrue(oldRun.isCurrent(next))
        assertFalse(oldRun.isCurrent(first))
        oldRun.retire()
        assertEquals(UnderlayChange.Unchanged, oldRun.select("a"))
        assertNull(oldRun.current)

        val successor = PhysicalNetworkEpochs<String>()
        successor.select("a")
        assertFalse(successor.isCurrent(first))
    }
}
