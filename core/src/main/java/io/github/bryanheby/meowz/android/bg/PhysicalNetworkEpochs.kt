package io.github.bryanheby.meowz.android.bg

/** Value snapshots only. Do not log addresses or Private DNS identifiers. */
internal data class UnderlayLinks(
    val egress: Egress,
    val dns: Dns,
) {
    data class Egress(val interfaceName: String?, val addresses: Set<String>, val routes: Set<String>)
    data class Dns(val servers: List<String>, val privateActive: Boolean, val privateName: String?, val domains: String?)
}

internal enum class UnderlayChange { Unchanged, Initial, Lost, DnsOnly, Egress }

/** Splits name resolution changes from egress changes and owns the direct-DNS reply generation. */
internal class PhysicalNetworkEpochs<N : Any>(
    private val onEgressChanged: (N) -> Unit = {},
    private val publishRevision: (Long, Boolean) -> Boolean = { _, _ -> true },
) {
    data class Path<N>(val network: N, val egressEpoch: Long, val dnsEpoch: Long, private val owner: Any)

    private val owner = Any()
    private var link: UnderlayLinks? = null
    @Volatile
    var observedNetwork: N? = null
        private set
    private var egressEpoch = 0L
    private var dnsEpoch = 0L
    private var selected = false
    private var retired = false

    @Volatile
    var current: Path<N>? = null
        private set

    /** Stop accepting old answers as soon as another handle is announced. */
    @Synchronized
    fun selecting(network: N) {
        if (observedNetwork != network) select(null)
    }

    @Synchronized
    fun select(network: N?): UnderlayChange {
        if (retired) return UnderlayChange.Unchanged
        if (network == observedNetwork) {
            if (network != null && current == null) publish(network)
            return UnderlayChange.Unchanged
        }
        observedNetwork = network
        link = null
        egressEpoch++
        publish(network)
        if (network == null) return UnderlayChange.Lost
        val first = !selected
        selected = true
        return if (first) UnderlayChange.Initial else dispatchEgressChange(network)
    }

    @Synchronized
    fun update(network: N, value: UnderlayLinks): UnderlayChange {
        if (retired || network != observedNetwork) return UnderlayChange.Unchanged
        val previous = link
        link = value
        // The first LinkProperties payload seeds this path; an empty DNS
        // list is a real value, not a reason to ignore later recovery.
        if (previous == null || previous == value) {
            if (current == null) publish(network)
            return UnderlayChange.Unchanged
        }
        val changedEgress = previous.egress != value.egress
        if (changedEgress) egressEpoch++
        publish(network)
        return if (changedEgress) dispatchEgressChange(network) else UnderlayChange.DnsOnly
    }

    private fun dispatchEgressChange(network: N): UnderlayChange {
        // JNI advances the active run first. If its ownership was rejected,
        // neither DNS replies nor the outbound reset belong to this notice.
        if (current != null) onEgressChanged(network)
        return UnderlayChange.Egress
    }

    private fun publish(network: N?) {
        // Native must accept this revision before it can see a reply on it.
        // Java DNS callbacks read current without taking this monitor. Fence
        // the old path before the synchronous native publication can block.
        current = null
        val revision = ++dnsEpoch
        val accepted = publishRevision(revision, network != null)
        current = network?.takeIf { accepted }?.let { Path(it, egressEpoch, revision, owner) }
    }

    fun isCurrent(path: Path<N>): Boolean = path == current

    @Synchronized
    fun retire() {
        retired = true
        observedNetwork = null
        publish(null)
        link = null
    }
}
