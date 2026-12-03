package io.github.bryanheby.meowz.android.bg

/**
 * A false result means a worker may still be alive, not that the stop failed
 * permanently. Only the current run's positive acknowledgement ends teardown.
 */
internal suspend fun awaitVpnShutdown(
    isCurrent: () -> Boolean,
    attempt: suspend () -> Boolean,
    onUnconfirmed: () -> Unit,
    waitBeforeRetry: suspend () -> Unit,
): Boolean {
    var reported = false
    while (isCurrent()) {
        val stopped = attempt()
        if (!isCurrent()) return false
        if (stopped) return true
        if (!reported) {
            onUnconfirmed()
            reported = true
        }
        waitBeforeRetry()
    }
    return false
}
