package io.github.madeye.meow.bg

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
internal class PhysicalNetworkEpochs<N : Any> {
    data class Path<N>(val network: N, val egressEpoch: Long, val dnsEpoch: Long, private val owner: Any)

    private val owner = Any()
    private var link: UnderlayLinks? = null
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
        if (current?.network != network) select(null)
    }

    @Synchronized
    fun select(network: N?): UnderlayChange {
        if (retired || network == current?.network) return UnderlayChange.Unchanged
        link = null
        egressEpoch++
        dnsEpoch++
        current = network?.let { Path(it, egressEpoch, dnsEpoch, owner) }
        if (network == null) return UnderlayChange.Lost
        val first = !selected
        selected = true
        return if (first) UnderlayChange.Initial else UnderlayChange.Egress
    }

    @Synchronized
    fun update(network: N, value: UnderlayLinks): UnderlayChange {
        if (retired || network != current?.network) return UnderlayChange.Unchanged
        val previous = link
        link = value
        // The first LinkProperties payload seeds this path; an empty DNS
        // list is a real value, not a reason to ignore later recovery.
        if (previous == null || previous == value) return UnderlayChange.Unchanged
        val changedEgress = previous.egress != value.egress
        if (changedEgress) egressEpoch++
        dnsEpoch++
        current = Path(network, egressEpoch, dnsEpoch, owner)
        return if (changedEgress) UnderlayChange.Egress else UnderlayChange.DnsOnly
    }

    fun isCurrent(path: Path<N>): Boolean = path == current

    @Synchronized
    fun retire() {
        retired = true
        current = null
        link = null
    }
}
