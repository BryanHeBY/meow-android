package io.github.bryanheby.meowz.android.bg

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
    fun onlyAcceptedEgressChangesDispatchTheCurrentRunReset() {
        val resets = mutableListOf<String>()
        var accepted = true
        val observed = PhysicalNetworkEpochs<String>(
            onEgressChanged = { resets += it },
            publishRevision = { _, _ -> accepted },
        )
        observed.select("wifi")
        observed.update("wifi", links())
        observed.update("wifi", links(servers = emptyList()))
        observed.update("wifi", links())
        assertTrue(resets.isEmpty())

        observed.update("wifi", links(gateway = "192.0.2.254"))
        observed.update("wifi", links(gateway = "192.0.2.254"))
        assertEquals(listOf("wifi"), resets)

        observed.select(null)
        observed.select("wifi")
        assertEquals(listOf("wifi", "wifi"), resets)

        accepted = false
        observed.update("wifi", links())
        observed.update("wifi", links(gateway = "192.0.2.254"))
        observed.select("cell")
        assertEquals(listOf("wifi", "wifi"), resets)
        observed.retire()
        accepted = true
        observed.select("wifi")
        observed.update("wifi", links())
        assertEquals(listOf("wifi", "wifi"), resets)
    }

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
    fun scopeRejectionDoesNotPublishUntilTheNextNoticeIsAccepted() {
        var accept = false
        val revisions = mutableListOf<Long>()
        val observed = PhysicalNetworkEpochs<String> { revision, _ ->
            revisions += revision
            accept
        }
        assertEquals(UnderlayChange.Initial, observed.select("wifi"))
        assertEquals("wifi", observed.observedNetwork)
        assertNull(observed.current)
        accept = true
        observed.update("wifi", links())
        val ready = requireNotNull(observed.current)
        assertEquals(listOf(1L, 2L), revisions)
        accept = false
        observed.update("wifi", links(servers = emptyList()))
        assertNull(observed.current)
        assertFalse(observed.isCurrent(ready))
        assertEquals("wifi", observed.observedNetwork)
    }

    @Test
    fun pendingPublicationAlreadyFencesThePreviousDnsPath() {
        lateinit var observed: PhysicalNetworkEpochs<String>
        var previous: PhysicalNetworkEpochs.Path<String>? = null
        val notices = mutableListOf<Pair<Long, Boolean>>()
        observed = PhysicalNetworkEpochs { revision, available ->
            // This fake runs at the synchronous JNI boundary, before its ACK.
            // The VPN's late-reply check uses the same lock-free reads.
            assertNull(observed.current)
            previous?.let { assertFalse(observed.isCurrent(it)) }
            notices += revision to available
            true
        }
        observed.select("wifi")
        observed.update("wifi", links())
        previous = requireNotNull(observed.current)
        assertEquals(UnderlayChange.DnsOnly, observed.update("wifi", links(servers = emptyList())))
        val wifi = requireNotNull(observed.current)
        assertEquals(requireNotNull(previous).egressEpoch, wifi.egressEpoch)

        previous = wifi
        observed.selecting("cell")
        assertNull(observed.current)
        assertEquals(UnderlayChange.Egress, observed.select("cell"))
        previous = requireNotNull(observed.current)
        observed.retire()
        assertNull(observed.current)
        assertEquals(listOf(1L to true, 2L to true, 3L to false, 4L to true, 5L to false), notices)
    }

    @Test
    fun identicalLinksAfterSameHandleReconnectDoNotResurrectRetiredGeneration() {
        var accept = true
        val notices = mutableListOf<Pair<Long, Boolean>>()
        val observed = PhysicalNetworkEpochs<String> { revision, available ->
            notices += revision to available
            accept
        }
        val unchangedLinks = links()
        assertEquals(UnderlayChange.Initial, observed.select("wifi"))
        assertEquals(UnderlayChange.Unchanged, observed.update("wifi", unchangedLinks))
        val retired = requireNotNull(observed.current)
        assertEquals(UnderlayChange.Lost, observed.select(null))
        assertNull(observed.current)

        accept = false
        assertEquals(UnderlayChange.Egress, observed.select("wifi"))
        assertNull(observed.current)
        assertFalse(observed.isCurrent(retired))

        accept = true
        assertEquals(UnderlayChange.Unchanged, observed.update("wifi", unchangedLinks))
        val recovered = requireNotNull(observed.current)
        assertEquals(retired.egressEpoch + 2, recovered.egressEpoch)
        assertFalse(observed.isCurrent(retired))
        assertEquals(UnderlayChange.Unchanged, observed.update("wifi", unchangedLinks))
        assertTrue(observed.isCurrent(recovered))
        assertEquals(listOf(1L to true, 2L to false, 3L to true, 4L to true), notices)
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
