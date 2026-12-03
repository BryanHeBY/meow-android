package io.github.bryanheby.meowz.android.bg

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnShutdownTest {
    @Test
    fun `stop timeout reports once and waits for a positive acknowledgement`() = runBlocking {
        val calls = mutableListOf<String>()
        var attempts = 0
        val stopped = awaitVpnShutdown(
            isCurrent = { true },
            attempt = { calls += "stop"; ++attempts == 3 },
            onUnconfirmed = { calls += "unconfirmed" },
            waitBeforeRetry = { calls += "retry" },
        )
        assertTrue(stopped)
        assertEquals(listOf("stop", "unconfirmed", "retry", "stop", "retry", "stop"), calls)
    }

    @Test
    fun `retired run cannot publish terminal success even if its worker returns`() = runBlocking {
        var current = true
        val stopped = awaitVpnShutdown(
            isCurrent = { current },
            attempt = { current = false; true },
            onUnconfirmed = { error("Stale completion must not be delivered") },
            waitBeforeRetry = { error("No retry belongs to a retired run") },
        )
        assertFalse(stopped)
    }
}
