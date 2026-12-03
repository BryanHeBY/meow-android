package io.github.bryanheby.meowz.android.bg

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Network
import android.net.DnsResolver
import android.os.Build
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import androidx.core.content.ContextCompat
import io.github.bryanheby.meowz.android.Core
import io.github.bryanheby.meowz.android.core.BuildConfig
import io.github.bryanheby.meowz.android.core.MeowzAndroidCore
import io.github.bryanheby.meowz.android.diagnostics.FaultDiagnostics
import io.github.bryanheby.meowz.android.diagnostics.FaultKind
import io.github.bryanheby.meowz.android.diagnostics.FaultProcess
import io.github.bryanheby.meowz.android.preference.DataStore
import io.github.bryanheby.meowz.android.preference.PerAppConfigStore
import io.github.bryanheby.meowz.android.repo.PerAppMode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import timber.log.Timber
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import android.net.VpnService as BaseVpnService

class VpnService : BaseVpnService(), BaseService.Interface {
    companion object {
        // Android exposes one VPN interface for this process, not one per Service.
        private val tunChanges = Mutex()
        private const val VPN_MTU = 1500

        /** `android.os.Process.INVALID_UID`, a constant that only exists from API 29. */
        private const val INVALID_UID = -1

        /**
         * Starts the VPN. The caller must already hold VPN consent
         * ([android.net.VpnService.prepare] returned null); without it the
         * service just stops itself again.
         *
         * startForegroundService rather than startService, so callers that
         * are not on screen (a Quick Settings tile, the service restarting
         * itself) work too: an app holding VPN consent is exempt from the
         * background foreground-service start restriction, and the service
         * answers the call with startForeground() on every path. A background
         * caller with no such exemption gets an IllegalStateException
         * (ForegroundServiceStartNotAllowedException on Android 12+).
         *
         * False when the system could not launch the `:vpn` process for the
         * service: AMS reports any such failure as "Unable to start service
         * …: process is bad", thrown in the caller as a SecurityException.
         */
        fun start(context: Context): Boolean = try {
            ContextCompat.startForegroundService(context, Intent(context, VpnService::class.java))
            true
        } catch (e: SecurityException) {
            // Uncaught it took down the caller, the UI process (#119). The VPN
            // just stays Stopped; the caller tells the user. IllegalState keeps
            // propagating: the QS tile's activity fallback depends on it.
            Timber.w(e, "VpnService: start refused")
            false
        }
    }

    inner class NullConnectionException : NullPointerException(), BaseService.ExpectedException {
        override fun getLocalizedMessage() = "Reboot required"
    }

    override val data = BaseService.Data(this)
    override val tag: String get() = "MeowzAndroidVpnService"
    override fun createNotification(): ServiceNotification =
        ServiceNotification(this)

    private var conn: ParcelFileDescriptor? = null
    private var attachmentSequence = 0L
    private var ownedAttachment = 0L
    private var tunPlan: TunPlan? = null
    private var proxyForwarding = true
    private var overlayApplyUnknown = false

    private var metered = false
    private var networkChanges: NetworkChangeRecorder? = null
    /** Keeps the declared underlying network current, below API 29 only. */
    private var underlying: DefaultNetwork? = null
    private val directNetwork: Network? get() = data.engineInstance?.physicalNetwork

    override fun onBind(intent: Intent) = when (intent.action) {
        SERVICE_INTERFACE -> super<BaseVpnService>.onBind(intent)
        else -> super<BaseService.Interface>.onBind(intent)
    }

    /** Native worker stopped without a shutdown request. Do not forward exception text. */
    @androidx.annotation.Keep
    fun recordUnexpectedTunExit(attachment: Long, code: Int) {
        data.binder.launch {
            tunChanges.withLock {
                // A failed start never published a plan. A replaced or stopped
                // attachment cannot shut down its successor.
                if (attachment == ownedAttachment && tunPlan != null) {
                    FaultDiagnostics.record(FaultProcess.VPN, FaultKind.TUN_EXIT, code)
                    stopRunner()
                }
            }
        }
    }

    override fun onRevoke() = stopRunner()

    override suspend fun killProcesses(): Boolean = tunChanges.withLock {
        underlying?.stop()
        underlying = null
        networkChanges?.stop()
        networkChanges = null
        if (!super.killProcesses()) return@withLock false
        ownedAttachment = 0L
        closeTun(conn)
        conn = null
        tunPlan = null
        overlayApplyUnknown = false
        proxyForwarding = true
        data.setForwarding(0)
        true
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int =
        super<BaseService.Interface>.onStartCommand(intent, flags, startId)

    override suspend fun preInit() {
        if (prepare(this) != null) throw NullConnectionException()
    }

    override suspend fun startProcesses() = tunChanges.withLock {
        val configDir = File(Core.deviceStorage.noBackupFilesDir, "meow")
        configDir.mkdirs()
        data.engineInstance!!.start(configDir, this)
        startVpn()
    }

    override val isVpnService get() = true

    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }

    /**
     * The uid of the app that owns one tunnelled flow, or
     * [INVALID_UID] when the system cannot tell (Android 9 and older
     * have no such query). Called over JNI from the FFI's owner.rs, on a
     * worker thread, for each new TCP connection and UDP session;
     * [localAddr] / [remoteAddr] are the app socket's raw IPv4 or IPv6
     * address bytes.
     */
    fun connectionOwnerUid(
        protocol: Int,
        localAddr: ByteArray,
        localPort: Int,
        remoteAddr: ByteArray,
        remotePort: Int,
    ): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return INVALID_UID
        return try {
            connectivity.getConnectionOwnerUid(
                protocol,
                InetSocketAddress(InetAddress.getByAddress(localAddr), localPort),
                InetSocketAddress(InetAddress.getByAddress(remoteAddr), remotePort),
            )
        } catch (_: Exception) {
            // Must not reach the native caller: SecurityException once this
            // service is no longer the active VPN, IllegalArgumentException for
            // a protocol the platform rejects.
            INVALID_UID
        }
    }

    /**
     * The first package installed under [uid], or null for uids no package
     * owns (root, system daemons). Called over JNI from the FFI's owner.rs,
     * which caches the answer per uid.
     */
    fun packageForUid(uid: Int): String? = packageManager.getPackagesForUid(uid)?.firstOrNull()

    @androidx.annotation.Keep
    fun packagesForOverlayUid(uid: Int): Array<String> =
        packageManager.getPackagesForUid(uid) ?: emptyArray()

    /** Protect only the explicit direct fallback, never routes under lockdown. */
    @androidx.annotation.Keep
    fun protectDirectSocket(fd: Int): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && !isLockdownEnabled && protect(fd)

    /** System DNS on the physical network, including the platform's Private DNS. */
    @androidx.annotation.Keep
    fun resolveDirectDns(query: ByteArray, expectedRevision: Long): ByteArray? =
        resolvePhysicalDns(query, expectedRevision, direct = true)

    @androidx.annotation.Keep
    fun resolveCoreDns(query: ByteArray, expectedRevision: Long): ByteArray? =
        resolvePhysicalDns(query, expectedRevision, direct = false)

    @androidx.annotation.Keep
    fun resolveCoreHostname(host: String, expectedRevision: Long): Array<ByteArray>? {
        val owner = data.engineInstance ?: return null
        val path = owner.directDnsPath()?.takeIf { it.dnsEpoch == expectedRevision } ?: return null
        return runCatching {
            path.network.getAllByName(host).takeIf {
                data.engineInstance === owner && owner.isCurrentDirectDnsPath(path)
            }?.map { it.address }?.toTypedArray()
        }.getOrNull()
    }

    private fun resolvePhysicalDns(query: ByteArray, expectedRevision: Long, direct: Boolean): ByteArray? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q || (direct && isLockdownEnabled)) return null
        if (query.size !in 12..4096) return null
        val owner = data.engineInstance ?: return null
        val path = owner.directDnsPath()?.takeIf { it.dnsEpoch == expectedRevision } ?: return null
        val network = path.network
        val capabilities = connectivity.getNetworkCapabilities(network) ?: return null
        if (!capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return null
        val signal = CancellationSignal()
        val result = CompletableFuture<ByteArray?>()
        return try {
            DnsResolver.getInstance().rawQuery(
                network, query, DnsResolver.FLAG_EMPTY, { it.run() }, signal,
                object : DnsResolver.Callback<ByteArray> {
                    override fun onAnswer(answer: ByteArray, rcode: Int) {
                        result.complete(answer.takeIf { it.size in 12..4096 })
                    }
                    override fun onError(error: DnsResolver.DnsException) {
                        result.complete(null)
                    }
                },
            )
            val answer = result.get(3, TimeUnit.SECONDS)
            answer.takeIf {
                (!direct || !isLockdownEnabled) && data.engineInstance === owner && owner.isCurrentDirectDnsPath(path)
            }
        } catch (_: Exception) {
            null
        } finally {
            signal.cancel()
        }
    }

    /**
     * Snapshot directly attached IPv4 networks before establishing our own VPN.
     * Default routes and the gateway's remote routes are not local subnets.
     */
    private fun overlayConfig(reconfiguring: Boolean): JSONObject {
        if (!BuildConfig.ZEROTIER) return JSONObject()
        val settings = OverlayPlatform.configText() ?: return JSONObject()
        val config = JSONObject(settings).apply { remove("saved_networks") }
        if (!config.optBoolean("enabled")) return config
        val network = directNetwork ?: connectivity.activeNetwork
        val capabilities = network?.let(connectivity::getNetworkCapabilities)
        // Do not rebuild the local-LAN exclusions from the VPN itself if the
        // physical network has yet to be reported on a live session.
        check(!reconfiguring || capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true) {
            "Physical network has not been identified"
        }
        val localRoutes = if (capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true) {
            connectivity.getLinkProperties(network)?.localIpv4Cidrs().orEmpty()
        } else emptyList()
        return config.put("local_cidrs", JSONArray(localRoutes))
    }

    private fun buildPlan(reconfiguring: Boolean = false): TunPlan {
        val overlayConfig = overlayConfig(reconfiguring)
        // Per-app VPN routing — the file store is authoritative: this process
        // caches SharedPreferences for its whole lifetime, so edits saved
        // after the first establish would never reach the next one. A file
        // holding a mode this build does not know is treated like a missing
        // one: the prefs keys are written alongside every save and stand in.
        val perApp = PerAppConfigStore.default.load()
            ?.takeIf { PerAppMode.from(it.mode) != null }
        val perAppPackages: Set<String> = perApp?.packages ?: try {
            JSONArray(DataStore.perAppPackages).let { arr ->
                (0 until arr.length()).map { arr.getString(it) }.toSet()
            }
        } catch (_: Exception) { emptySet() }
        val perAppMode = perApp?.mode ?: DataStore.perAppMode

        // Note: we deliberately do NOT add the app package to
        // `addDisallowedApplication` here. The engine and tun2socks run in
        // the `:vpn` process and rely on `VpnService.protect(fd)` (called
        // from the patched meow-proxy connect hook and the meow-dns
        // SocketFactory) to bypass the TUN on a per-socket basis. Excluding
        // the whole app's uid would also exempt traffic users may want to
        // intercept (e.g. a built-in browser preview) and would shadow the
        // protect path the rest of the stack is designed around.
        val clash = VpnAppCapture.fromClash(PerAppMode.from(perAppMode), perAppPackages)
        val capture = if (overlayConfig.optBoolean("enabled")) {
            val mode = overlayConfig.getString("app_mode")
            require(mode in setOf("all", "allow", "exclude")) { "Invalid ZeroTier app policy" }
            val overlayPackages = overlayConfig.optJSONArray("packages")?.let { list ->
                (0 until list.length()).map { list.getString(it) }.toSet()
            }.orEmpty()
            val overlay = VpnAppCapture(mode, overlayPackages)
            check(Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q ||
                    (clash.mode == "all" && (overlay.mode == "all" ||
                        (overlay.mode == "exclude" && overlay.packages.isEmpty())))) {
                "Separate VPN app rules need Android 10 or later"
            }
            overlayConfig.put("clash_app_mode", clash.mode)
                .put("clash_packages", JSONArray(clash.packages))
            clash.union(overlay)
        } else clash

        val instance = checkNotNull(data.engineInstance)
        return TunPlan(
            envelope = TunEnvelope(capture, instance.tunIpv6(), metered),
            overlayEnabled = overlayConfig.optBoolean("enabled"),
            overlayJson = overlayConfig.toString(),
            dnsHijacking = instance.dnsHijacking,
        )
    }

    private fun establish(plan: TunPlan): ParcelFileDescriptor {
        val builder = Builder()
            .setSession("meowz-android VPN")
            .setMtu(VPN_MTU)
        configureVpnIp(plan.envelope.ipv6, builder::addAddress, builder::addRoute, builder::addDnsServer)
        val capture = plan.envelope.capture
        when (capture.mode) {
            "exclude" -> for (pkg in capture.packages) {
                try { builder.addDisallowedApplication(pkg) }
                catch (_: android.content.pm.PackageManager.NameNotFoundException) { }
            }
            "allow" -> {
                var installed = 0
                for (pkg in capture.packages) {
                    try {
                        builder.addAllowedApplication(pkg)
                        installed++
                    } catch (_: android.content.pm.PackageManager.NameNotFoundException) { }
                }
                // Android interprets an empty Builder allowlist as all apps.
                check(installed > 0) { "None of the selected VPN apps are installed" }
            }
        }

        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(plan.envelope.metered)
        return builder.establish() ?: throw NullConnectionException()
    }

    private fun closeTun(fd: ParcelFileDescriptor?) {
        if (fd == null) return
        try {
            fd.close()
        } catch (e: java.io.IOException) {
            Timber.w(e, "VPN interface close failed")
        }
    }

    private suspend fun attachTun(fd: ParcelFileDescriptor, plan: TunPlan) {
        val instance = checkNotNull(data.engineInstance)
        val nativeConfig = plan.nativeConfig(proxyForwarding)
        val attachment = ++attachmentSequence
        ownedAttachment = attachment
        try {
            withContext(Dispatchers.IO) {
                instance.startTun2Socks(this@VpnService, fd.fd, nativeConfig, attachment)
            }
        } catch (e: MeowzAndroidInstance.TunRetirementPending) {
            throw e
        } catch (e: kotlinx.coroutines.CancellationException) {
            // The JNI result may have completed before coroutine cancellation.
            throw e
        } catch (e: Exception) {
            ownedAttachment = 0L
            throw e
        }
    }

    private suspend fun stopTunAttachment(): Boolean {
        val instance = data.engineInstance ?: return false
        val attachment = ownedAttachment
        val stopped = withContext(Dispatchers.IO) { instance.stopTun2Socks(attachment) }
        if (stopped) ownedAttachment = 0L
        return stopped
    }

    private fun publishForwarding() {
        val plan = tunPlan
        val proxy = if (plan != null && proxyForwarding && data.engineInstance?.profile?.id != 0L)
            ForwardingControl.PROXY else 0
        val overlay = if (!overlayApplyUnknown && plan?.overlayEnabled == true) ForwardingControl.ZEROTIER else 0
        data.setForwarding(proxy or overlay)
    }

    private suspend fun startVpn() {
        proxyForwarding = true
        overlayApplyUnknown = false
        val plan = buildPlan()
        val fd = establish(plan)
        conn = fd
        attachTun(fd, plan)
        tunPlan = plan
        publishForwarding()
        // Records in the logbook which network the VPN sits on, and what the
        // apps on it are told, as the networks change.
        networkChanges?.stop()
        val networkChanges = NetworkChangeRecorder(this).also { it.start() }
        this.networkChanges = networkChanges
        // The underlying network. From API 29 a VPN that declares none sits on
        // the default network and follows it, its capabilities included; one
        // it declares is what Android answers the apps on it with
        // (getActiveNetworkInfo), even once that network is gone. A VPN that
        // declared the Wi-Fi it then left had the apps believe they were
        // offline until it restarted. Below API 29 nothing is followed, so
        // the declaration follows the default network instead, as
        // Clash Meta for Android does.
        underlying?.stop()
        underlying = if (Build.VERSION.SDK_INT < 29) {
            DefaultNetwork(this) { network, _ ->
                setUnderlyingNetworks(network?.let { arrayOf(it) })
                networkChanges.declare(network)
                Timber.d("VpnService: setUnderlyingNetworks=$network")
            }.also { it.start() }
        } else {
            null
        }
    }

    override suspend fun applyZeroTier(): Int = tunChanges.withLock {
        if (!BuildConfig.ZEROTIER) return@withLock ForwardingControl.OFFLINE
        if (data.state != BaseService.State.Connected) {
            return@withLock if (data.state == BaseService.State.Stopped)
                ForwardingControl.OFFLINE else ForwardingControl.FAILED
        }
        if (data.engineInstance?.ownsTunAttachment(ownedAttachment) != true)
            return@withLock ForwardingControl.INDETERMINATE
        try {
            val proposed = buildPlan(reconfiguring = true)
            if (!proposed.overlayEnabled && (!proxyForwarding || data.engineInstance?.profile?.id == 0L)) {
                // There is no remaining tunnel to keep available.
                stopRunner()
                return@withLock ForwardingControl.STOPPED
            }
            val old = tunPlan
            if (!overlayApplyUnknown && proposed == old) return@withLock ForwardingControl.APPLIED
            val replaceInterface = old == null || old.envelope.requiresNewInterface(proposed.envelope)
            if (!replaceInterface && !overlayApplyUnknown) {
                when (withContext(Dispatchers.IO) {
                    OverlayPlatform.apply(proposed.nativeConfig(proxyForwarding))
                }) {
                    0 -> {
                        tunPlan = proposed
                        publishForwarding()
                        return@withLock ForwardingControl.APPLIED
                    }
                    1 -> Unit // same interface, native forwarding only needs rebuilding
                    -2 -> {
                        // Native began a transition but has not acknowledged it.
                        // The meowz engine stays active; don't guess the ZT state.
                        overlayApplyUnknown = true
                        publishForwarding()
                        return@withLock ForwardingControl.INDETERMINATE
                    }
                    else -> return@withLock ForwardingControl.FAILED
                }
            }
            replaceForwarding(old, proposed, replaceInterface)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.w(e, "applying ZeroTier settings failed")
            ForwardingControl.FAILED
        }
    }

    /** Rebind a data-plane only; never recreate MeowzAndroidInstance or its controller.
     * A scoped native stop must acknowledge before any Android interface change.
     * If Android rejects establishment, reopen the still-owned incumbent FD.
     */
    private suspend fun replaceForwarding(old: TunPlan?, proposed: TunPlan, replaceInterface: Boolean): Int {
        val previousFd = conn
        if (!stopTunAttachment()) {
            tunPlan = null
            publishForwarding()
            return ForwardingControl.INDETERMINATE
        }
        tunPlan = null
        val nextFd = try {
            if (replaceInterface || previousFd == null) establish(proposed) else previousFd
        } catch (e: Exception) {
            Timber.w(e, "VPN interface replacement rejected")
            return restoreForwarding(old, previousFd, establishPrevious = false)
        }
        conn = nextFd
        if (previousFd !== nextFd) closeTun(previousFd)
        try {
            attachTun(nextFd, proposed)
            tunPlan = proposed
            overlayApplyUnknown = false
            publishForwarding()
            return ForwardingControl.REBUILT
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: MeowzAndroidInstance.TunRetirementPending) {
            Timber.w(e, "new VPN forwarding failed; waiting for retirement before rollback")
            val retired = stopTunAttachment()
            if (!retired) {
                // Keep the existing Android interface fail closed. Never install an
                // old net plan or release the attachment while native still owns it.
                publishForwarding()
                return ForwardingControl.INDETERMINATE
            }
        } catch (e: Exception) {
            Timber.w(e, "new VPN forwarding failed; restoring previous plan")
        }
        return restoreForwarding(old, nextFd, establishPrevious = replaceInterface)
    }

    // Invoked only after the failed or previous worker was acknowledged.
    private suspend fun restoreForwarding(old: TunPlan?, currentFd: ParcelFileDescriptor?, establishPrevious: Boolean): Int {
        if (old != null && currentFd != null && !overlayApplyUnknown) {
            try {
                val recovery = if (establishPrevious) establish(old) else currentFd
                conn = recovery
                if (recovery !== currentFd) closeTun(currentFd)
                attachTun(recovery, old)
                tunPlan = old
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: MeowzAndroidInstance.TunRetirementPending) {
                Timber.w(e, "rollback VPN worker retirement is still pending")
                publishForwarding()
                return ForwardingControl.INDETERMINATE
            } catch (e: Exception) {
                Timber.w(e, "previous forwarding could not be restored")
            }
        }
        publishForwarding()
        return ForwardingControl.FAILED
    }

    override suspend fun setProxyForwarding(enabled: Boolean): Int = tunChanges.withLock {
        if (!BuildConfig.ZEROTIER) return@withLock ForwardingControl.OFFLINE
        val plan = tunPlan
        if (data.state != BaseService.State.Connected || overlayApplyUnknown || plan?.overlayEnabled != true ||
            data.engineInstance?.profile?.id == 0L
        ) return@withLock ForwardingControl.OFFLINE
        if (data.engineInstance?.ownsTunAttachment(ownedAttachment) != true)
            return@withLock ForwardingControl.INDETERMINATE
        if (proxyForwarding == enabled) return@withLock ForwardingControl.APPLIED
        if (withContext(Dispatchers.IO) { OverlayPlatform.setProxyForwarding(enabled) } != 0) {
            return@withLock ForwardingControl.FAILED
        }
        proxyForwarding = enabled
        publishForwarding()
        ForwardingControl.APPLIED
    }

    override fun onDestroy() {
        super.onDestroy()
        data.binder.close()
    }
}
