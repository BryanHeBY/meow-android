//! Rust half of the meow-android native stack — JNI surface for the Kotlin
//! VPN service.
//!
//! Embeds the meow-rs proxy engine (pinned to a release tag) and the
//! tun2socks layer in one cdylib. Outbound socket protection is wired
//! through upstream's `meow_common::SocketProtector` hook — see
//! `protect.rs` — so no proxy-side patches are needed. Every netstack TCP flow is dispatched
//! in-process via `meow_tunnel::tcp::handle_tcp` — no SOCKS5 loopback
//! hop. DNS is delegated to meow's resolver, pinned to fake-IP mode
//! (28.0.0.0/8) by `engine::strip_and_inject` but on the profile's own
//! upstreams or an explicit override. `live_dns` changes the resolver
//! without restarting the tunnel.
//! the tun2socks UDP/53 intercept hands every in-TUN DNS datagram straight to
//! `meow_dns::DnsServer::handle_query`.

mod app_controller;
mod configuration_override;
mod diagnostics;
#[cfg(all(feature = "zerotier", any(test, target_os = "android")))]
mod direct_exit;
mod dns_override;
mod engine;
mod fallback_geoip;
mod ip_info;
mod live_dns;
mod log_level;
mod logbook;
mod logging;
mod nameserver_policy_override;
mod outbound;
mod owner;
mod probe;
mod protect;
#[cfg(test)]
mod test_support;
mod traffic;
mod tun2socks;
mod tun_egress;
#[cfg(all(target_os = "android", feature = "zerotier"))]
mod zerotier;
#[cfg(all(feature = "zerotier", any(test, target_os = "android")))]
mod zerotier_config;
#[cfg(all(
    feature = "zerotier",
    any(target_os = "android", all(test, target_os = "linux"))
))]
mod zerotier_wake;
#[cfg(all(target_os = "android", feature = "zerotier"))]
mod zerotier_worker;

use dashmap::DashMap;
use jni::objects::{JClass, JObject, JString};
use jni::sys::{jboolean, jint, jlong, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use meow_api::log_stream::LogMessage;
use meow_api::ApiServer;
use meow_common::TunnelMode;
use meow_config::proxy_provider::ProxyProvider;
use meow_tunnel::Tunnel;
use parking_lot::{Mutex, RwLock};
use std::sync::{Arc, Once, OnceLock};
use tokio::sync::broadcast;

// ---------------------------------------------------------------------------
// Global allocator
//
// mimalloc instead of the platform malloc (scudo on Android API 30+).
// Empirically returns freed pages to the OS more aggressively under the
// allocation patterns meow + tun2socks generate (many short-lived
// per-flow allocations + the geoip mmdb scan), keeping VPN-service RSS
// closer to working set.
// ---------------------------------------------------------------------------

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

// ---------------------------------------------------------------------------
// Global state
// ---------------------------------------------------------------------------

static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

pub(crate) fn get_runtime() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(|| {
        // Worker count left at the tokio default (one per CPU). Blocking
        // pool capped at 2 so background work (file I/O, redb writes, geoip
        // mmdb scans) can't explode RSS via tokio's default 512-thread cap.
        // Per-thread stack stays at the tokio default (2 MB): capping it at
        // 512 KB overflowed on the latency-probe call chain (url_test →
        // adapter dial → DNS resolver → tracing → android_logger → logcat)
        // and SIGSEGV'd the :vpn process. Stacks are demand-paged, so the
        // real RSS cost is only the pages actually touched.
        tokio::runtime::Builder::new_multi_thread()
            .max_blocking_threads(2)
            .enable_all()
            .build()
            .expect("Failed to create tokio runtime")
    })
}

pub(crate) struct EngineState {
    pub(crate) tunnel: Tunnel,
    /// Authority to publish the process host resolver for this run only.
    host_resolver_lease: meow_common::HostResolverLease,
    /// Whether the VPN routes IPv6 into the TUN (see `engine::tun_ipv6`).
    tun_ipv6: bool,
    /// The profile and published state for live DNS settings.
    pub(crate) live_dns: Arc<live_dns::LiveDns>,
    /// The API's providers: a network switch resets the sessions of their
    /// proxies too, as no group may reach them (`outbound`).
    pub(crate) proxy_providers: Arc<DashMap<String, Arc<ProxyProvider>>>,
    outbound_reset: Arc<outbound::ResetFence>,
    #[cfg(any(test, all(target_os = "android", feature = "zerotier")))]
    direct_dns_path: Arc<tun_egress::direct_dns::RunPath>,
    controllers: Option<ControllerTasks>,
}

struct ControllerConfig {
    dashboard_addr: String,
    dashboard_secret: String,
    capability: String,
}

struct ControllerTasks {
    dashboard: tokio::task::JoinHandle<()>,
    app: tokio::task::JoinHandle<()>,
    app_controller: Arc<app_controller::AppController>,
}

pub(crate) static ENGINE: Mutex<Option<EngineState>> = Mutex::new(None);
// Serialize native attachment admission and post-ACK cleanup across service instances.
#[cfg(target_os = "android")]
static ANDROID_TUN_LIFECYCLE: Mutex<Option<i64>> = Mutex::new(None);
pub(crate) static HOME_DIR: Mutex<Option<String>> = Mutex::new(None);
// Overwritten on every engine start (and cleared on stop) so tun2socks' DNS
// intercept always queries the current session's resolver, not the first one.
pub(crate) static DNS_RESOLVER: RwLock<Option<meow_dns::ResolverSlot>> = RwLock::new(None);

// ---------------------------------------------------------------------------
// Thread-local error message
// ---------------------------------------------------------------------------

thread_local! {
    static LAST_ERROR: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

fn set_error(msg: String) {
    LAST_ERROR.with(|e| *e.borrow_mut() = msg);
}

fn get_error() -> String {
    LAST_ERROR.with(|e| e.borrow().clone())
}

// ---------------------------------------------------------------------------
// Minimal config
// ---------------------------------------------------------------------------

const MINIMAL_CONFIG: &str = "\
mode: rule\n\
log-level: info\n\
allow-lan: false\n\
proxies: []\n\
proxy-groups: []\n\
rules:\n\
  - MATCH,DIRECT\n\
";

// ---------------------------------------------------------------------------
// Process-wide tracing subscriber + log broadcast channel
//
// Mirrors meow-ios `engine::log_broadcast_tx` / `install_tracing_subscriber`.
// `set_global_default` can only be installed once per process; subsequent
// engine restarts reuse the same broadcast::Sender that was registered the
// first time.
// ---------------------------------------------------------------------------

fn log_broadcast_tx() -> &'static broadcast::Sender<LogMessage> {
    static TX: OnceLock<broadcast::Sender<LogMessage>> = OnceLock::new();
    TX.get_or_init(|| {
        let (tx, _rx) = broadcast::channel(128);
        tx
    })
}

fn install_tracing_subscriber() {
    log_level::install(log_broadcast_tx());
    spawn_log_buffer_drainer();
}

// ---------------------------------------------------------------------------
// In-memory log ring buffer for the Kotlin `getLogs` MethodChannel poll
//
// The logs screen polls every couple of seconds and appends whatever it gets,
// so reads have drain semantics: a background task accumulates formatted lines
// from the same broadcast channel the API `/logs` endpoint uses, and
// `nativeGetLogs` returns + clears the pending lines. The buffer is capped so
// it stays bounded while the screen is closed (oldest lines dropped first).
// ---------------------------------------------------------------------------

const LOG_BUFFER_CAP: usize = 2000;

fn log_buffer() -> &'static Mutex<std::collections::VecDeque<String>> {
    static BUF: OnceLock<Mutex<std::collections::VecDeque<String>>> = OnceLock::new();
    BUF.get_or_init(|| Mutex::new(std::collections::VecDeque::new()))
}

fn spawn_log_buffer_drainer() {
    static SPAWNED: Once = Once::new();
    SPAWNED.call_once(|| {
        let mut rx = log_broadcast_tx().subscribe();
        get_runtime().spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(msg) => {
                        let line = format!("{} {}", msg.level.as_str().to_uppercase(), msg.payload);
                        let mut buf = log_buffer().lock();
                        buf.push_back(line);
                        while buf.len() > LOG_BUFFER_CAP {
                            buf.pop_front();
                        }
                    }
                    // Reader fell behind the 128-slot channel; skip the gap.
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    });
}

fn drain_log_buffer() -> Vec<String> {
    log_buffer().lock().drain(..).collect()
}

// ---------------------------------------------------------------------------
// Engine lifecycle
// ---------------------------------------------------------------------------

#[cfg(test)]
fn start_engine(
    controllers: Option<ControllerConfig>,
    mode: Option<TunnelMode>,
    dns: engine::DnsUpstreams,
    profile_id: i64,
    source_dns_requires_builtin: bool,
) -> i32 {
    start_engine_with_policy(
        controllers,
        mode,
        dns,
        profile_id,
        source_dns_requires_builtin,
        Default::default(),
    )
}

#[cfg(test)]
fn start_engine_with_policy(
    controllers: Option<ControllerConfig>,
    mode: Option<TunnelMode>,
    dns: engine::DnsUpstreams,
    profile_id: i64,
    source_dns_requires_builtin: bool,
    nameserver_policy: nameserver_policy_override::NameserverPolicyOverride,
) -> i32 {
    start_engine_with_prepared_policy(
        controllers,
        mode,
        dns,
        profile_id,
        source_dns_requires_builtin,
        nameserver_policy,
        None,
    )
}

fn start_engine_with_prepared_policy(
    controllers: Option<ControllerConfig>,
    mode: Option<TunnelMode>,
    dns: engine::DnsUpstreams,
    profile_id: i64,
    source_dns_requires_builtin: bool,
    nameserver_policy: nameserver_policy_override::NameserverPolicyOverride,
    prepared: Option<meow_config::PreparedFallbackGeoIp>,
) -> i32 {
    logging::bridge_log("start_engine: acquiring ENGINE lock");
    let mut engine = ENGINE.lock();
    if engine.is_some() {
        set_error("proxy is already running".to_string());
        return -1;
    }

    let rt = get_runtime();
    match rt.block_on(start_engine_async(
        controllers,
        mode,
        dns,
        profile_id,
        source_dns_requires_builtin,
        nameserver_policy,
        prepared,
    )) {
        Ok((state, app_port)) => {
            logging::bridge_log("start_engine: engine started successfully");
            *DNS_RESOLVER.write() = Some(state.tunnel.resolver_slot());
            *engine = Some(state);
            i32::from(app_port)
        }
        Err(e) => {
            logging::bridge_log(&format!("start_engine: ERROR: {}", e));
            meow_common::logbook::engine_stopped(meow_common::logbook::Stop::Failed(&format!(
                "{e:#}"
            )));
            set_error(e.to_string());
            -1
        }
    }
}

async fn start_engine_async(
    controllers: Option<ControllerConfig>,
    mode: Option<TunnelMode>,
    dns: engine::DnsUpstreams,
    profile_id: i64,
    source_dns_requires_builtin: bool,
    nameserver_policy: nameserver_policy_override::NameserverPolicyOverride,
    prepared: Option<meow_config::PreparedFallbackGeoIp>,
) -> Result<(EngineState, u16), anyhow::Error> {
    if source_dns_requires_builtin && !matches!(dns, engine::DnsUpstreams::Builtin) {
        return Err(dns_override::DnsIssue::ResolverRejected.into());
    }
    let geoip = match prepared {
        Some(reader) => Some(reader),
        None if nameserver_policy.uses_prepared_geoip() => Some(fallback_geoip::prepare().await?),
        None => None,
    };
    install_tracing_subscriber();
    let tcp_policy = engine::StartupTcpPolicy::capture();
    let mut startup_logs = log_level::StartupLogLevel::new();

    // Resolve config path + set XDG_CONFIG_HOME (meow-config looks for
    // $XDG_CONFIG_HOME/meow/Country.mmdb). Our dir is .../no_backup/meow,
    // so XDG_CONFIG_HOME is the parent.
    let config_path = if let Some(dir) = HOME_DIR.lock().as_ref() {
        if let Some(parent) = std::path::Path::new(dir).parent() {
            std::env::set_var("XDG_CONFIG_HOME", parent);
            logging::bridge_log(&format!(
                "start_engine_async: set XDG_CONFIG_HOME={}",
                parent.display()
            ));
        }
        Some(format!("{}/config.yaml", dir))
    } else {
        None
    };

    // Geodata DBs are bundled in the APK and seeded into the engine home
    // dir by MeowInstance.copyGeoxAssets() before nativeStartEngine
    // fires. The on-disk files at `$XDG_CONFIG_HOME/meow/Country.mmdb` and
    // `…/GeoLite2-ASN.mmdb` are guaranteed to exist by the time we reach
    // load_config, so no pre-VPN network fetch is needed here. See
    // `core/build.gradle.kts` (downloadGeoxAssets) for the bundling path.

    // Apply DNS in a runtime copy. The minimal profile is used only when
    // there is no configuration file.
    let load_error = |error: anyhow::Error| {
        if dns.requires_profile() && !error.is::<dns_override::DnsIssue>() {
            dns_override::DnsIssue::ResolverRejected.into()
        } else {
            error
        }
    };
    let (loaded, loaded_from) = match config_path.as_deref() {
        Some(path) if std::path::Path::new(path).exists() => {
            logging::bridge_log(&format!(
                "start_engine_async: loading config from {path}, DNS mode: {}",
                dns.mode()
            ));
            // The logbook opens under the engine home (`XDG_CONFIG_HOME`,
            // set above) before the load, so the load's own events — a
            // provider that fails to fetch — are recorded.
            let profile = std::fs::read_to_string(path).unwrap_or_default();
            meow_common::logbook::apply(engine::logbook_enabled(&profile));
            let (ledger, ledger_options) = engine::traffic_ledger(&profile);
            meow_common::traffic_ledger::apply(ledger, ledger_options);
            let stripped_path = engine::sibling_stripped_path(path);
            (
                engine::load_stripped_config(
                    path,
                    &dns,
                    &nameserver_policy,
                    &mut startup_logs,
                    geoip.as_ref(),
                )
                .await
                .map_err(load_error)?,
                stripped_path.to_str().map(str::to_string),
            )
        }
        _ => {
            logging::bridge_log("start_engine_async: using minimal config");
            meow_common::logbook::apply(true);
            meow_common::traffic_ledger::apply(true, Default::default());
            let logs = &mut startup_logs;
            let prepared = geoip.as_ref();
            let loaded = engine::load_profile_with_policy(
                MINIMAL_CONFIG,
                &dns,
                &nameserver_policy,
                |stripped| {
                    Box::pin(async move {
                        let raw = meow_config::parse_raw_yaml(&stripped)?;
                        logs.apply(raw.log_level.as_deref());
                        engine::build_startup_config_with_geodata(raw, None, prepared).await
                    })
                },
            )
            .await
            .map_err(load_error)?;
            (loaded, None)
        }
    };
    // What the logbook's start entry names.
    let config_source = match (&loaded_from, config_path) {
        (Some(_), Some(path)) => path,
        _ => "built-in config".to_owned(),
    };
    let engine::Loaded {
        mut config,
        profile_dns,
    } = loaded;
    dns.check_targets(|name| config.proxies.get(name).map(Arc::as_ref))?;
    dns.check_resolver(&config.dns.resolver)?;
    logging::bridge_log(&format!(
        "start_engine_async: config loaded, proxies={}, rules={}",
        config.proxies.len(),
        config.rules.len()
    ));

    // JNI always supplies both controllers. Resolver-only host tests may
    // omit them so they can exercise the engine without network listeners.
    let controllers = if let Some(controllers) = controllers {
        let app = app_controller::AppController::new(controllers.capability)?;
        let dashboard_addr: std::net::SocketAddr = controllers.dashboard_addr.parse()?;
        anyhow::ensure!(
            dashboard_addr.ip().is_loopback(),
            "controller must bind to loopback"
        );
        config.api.external_controller = Some(dashboard_addr);
        let dashboard_secret =
            engine::api_secret(config.api.secret.take(), Some(controllers.dashboard_secret))
                .ok_or_else(|| anyhow::anyhow!("dashboard controller requires authentication"))?;
        // Bind both ports before spawning either server or publishing engine state.
        let dashboard_listener = tokio::net::TcpListener::bind(dashboard_addr)
            .await
            .map_err(|e| anyhow::anyhow!("bind dashboard controller: {e}"))?;
        let app_listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| anyhow::anyhow!("bind app controller: {e}"))?;
        let app_addr = app_listener.local_addr()?;
        Some((
            dashboard_addr,
            dashboard_secret,
            dashboard_listener,
            app_addr,
            app_listener,
            app,
        ))
    } else {
        None
    };
    let tun_ipv6 = engine::tun_ipv6(config.raw.ipv6);
    // The app's route-mode picker outlives a session, so its pick replaces
    // the profile's `mode:`. `raw` is what `GET /configs` echoes back.
    if let Some(mode) = mode {
        logging::bridge_log(&format!("start_engine_async: route mode override {mode}"));
        config.general.mode = mode;
        config.raw.mode = Some(mode.to_string());
    }

    // Install the global host-resolver hook so `meow_common::connect_tcp_host`
    // (used by every proxy adapter that dials by hostname — Trojan, VLESS,
    // SS, SOCKS5, HTTP, …) routes the lookup through meow-rs's own
    // `Resolver` instead of libc's `getaddrinfo`. Critical on Android: the
    // VPN's DNS server is `172.19.0.2` (our TUN), so `getaddrinfo` would
    // loop the query back through the engine's fake-IP pool and the
    // protected outbound socket would then try to dial a non-routable
    // `28.0.0.0/8` address. `proxy_resolver` is the config's
    // `proxy-server-nameserver` pool, used for proxy-server hostnames when set.
    // Unconditional, as meow-app does on the VPN platforms. Claim it for this
    // run rather than replacing a pre-existing owner; any failure drops the
    // lease, and every subsequent DNS publication must use the same authority.
    let host_resolver_lease = meow_common::HostResolverLease::claim(Arc::new(
        meow_dns::ResolverHostHook::new_with_proxy_resolver(
            Arc::clone(&config.dns.resolver),
            config.dns.proxy_resolver.clone(),
        ),
    ))?;

    // Same startup order as meow-app's `run`: share the config's resolver
    // slot, install the provider dialer registry before the first
    // `update_routing` (provider nodes resolve `dialer-proxy` against it),
    // then publish the routing table in one step.
    let raw_config = Arc::new(RwLock::new(config.raw.clone()));
    let mut tunnel = Tunnel::new_with_slot(Arc::clone(&config.dns.resolver_slot));
    anyhow::ensure!(
        tunnel.set_host_resolver_publisher(host_resolver_lease.publisher()),
        "a new tunnel already has a host resolver publisher"
    );
    tunnel.set_dns_outbound_cell(config.provider_dns_cell.clone());
    tunnel.set_dialer_registry(config.provider_dialer_registry.clone());
    tunnel.set_mode(config.general.mode);
    tunnel.set_connection_notes(config.general.connection_notes);
    tunnel.set_process_lookup_mode(engine::android_process_lookup(
        config.general.find_process_mode,
    ));
    // The health mode is process-wide in meow-proxy. Apply it on every
    // engine start, including the default, before any health checks start.
    engine::apply_unified_delay(&config.raw);
    // The profile's `tcp-idle-timeout` (off unless set): ends relays silent
    // in both directions, which TUN netstack flows need since keepalive
    // never reaches them.
    tunnel.set_tcp_idle_timeout(config.general.tcp_idle_timeout);
    tunnel.update_routing(
        config.proxies,
        config.rules,
        config.sub_rules,
        config.dialer_registry,
    );
    // The UDP NAT sweeper: evicts sessions idle in both directions (the
    // tun2socks reply readers touch the same clock on every reply).
    tunnel.spawn_background_tasks();
    // Periodic probes for url-test / fallback groups. The tasks hold a weak
    // tunnel handle, so they end with the engine.
    tunnel.reconcile_health_checks(&meow_config::extract_health_check_specs(
        config.raw.proxy_groups.as_deref().unwrap_or(&[]),
    ));

    let proxy_providers: Arc<DashMap<_, _>> =
        Arc::new(config.proxy_providers.into_iter().collect());
    let rule_providers = Arc::new(RwLock::new(config.rule_providers));
    // No DNS listener: tun2socks answers in-TUN queries in-process.
    let dns_server = Arc::new(RwLock::new(None));
    let controller_geoip = geoip.clone();
    let live_dns = Arc::new(live_dns::LiveDns::new(
        profile_id,
        profile_dns,
        source_dns_requires_builtin,
        nameserver_policy,
        geoip,
        loaded_from,
        dns,
        &config.dns.resolver,
        Arc::clone(&raw_config),
        Arc::clone(&rule_providers),
        Arc::clone(&dns_server),
    ));

    // `interval:` refresh loops for rule and proxy providers.
    let rule_provider_refresh =
        Arc::new(meow_config::rule_provider_refresh::RefreshSupervisor::default());
    rule_provider_refresh.reconcile(&rule_providers);
    // Record the providers the load left out now that it is running.
    config.dropped_providers.record();
    let proxy_provider_refresh =
        Arc::new(meow_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor::default());
    proxy_provider_refresh.reconcile(&proxy_providers, config.raw.proxy_providers.as_ref());

    // Providers the load left owing a remote fetch (served from their cache,
    // cut off by the deadline, failed, or with a `proxy:` that could not
    // resolve before `update_routing`) fetch now, retrying with backoff.
    meow_config::proxy_provider::spawn_deferred_initial_fetches(&proxy_providers);

    let listeners_for_api = config.listeners.named.clone();
    let log_tx = log_broadcast_tx().clone();

    let api_server = |addr, secret| {
        let server = ApiServer::new(
            tunnel.clone(),
            Some(addr),
            Some(secret),
            meow_config::ApiCorsConfig::default(),
            // No persistence path: the app restarts the engine to apply a
            // profile. The policy below also protects the running config.
            None,
            Arc::clone(&raw_config),
            log_tx.clone(),
            Arc::clone(&proxy_providers),
            Arc::clone(&rule_providers),
            Arc::clone(&rule_provider_refresh),
            Arc::clone(&proxy_provider_refresh),
            listeners_for_api.clone(),
            // Keep the built-in dashboard; no profile external web root.
            None,
            Arc::clone(&dns_server),
            config.provider_dialer_registry.clone(),
            // No embedded NTP supervisor in the Android service.
            None,
        )
        .with_managed_effective_config();
        if let Some(prepared) = &controller_geoip {
            server.with_managed_fallback_geoip(prepared.clone())
        } else {
            server
        }
    };
    let (controllers, app_port) = match controllers {
        Some((
            dashboard_addr,
            secret,
            dashboard_listener,
            app_addr,
            app_listener,
            app_controller,
        )) => {
            let dashboard = api_server(dashboard_addr, secret);
            let app = api_server(app_addr, app_controller.secret()).router();
            let dashboard = tokio::spawn(async move {
                if let Err(e) = dashboard.run_on(dashboard_listener).await {
                    tracing::error!("Dashboard controller error: {}", e);
                }
            });
            let app = tokio::spawn({
                let app_controller = Arc::clone(&app_controller);
                async move {
                    if let Err(e) = app_controller.serve(app_listener, app).await {
                        tracing::error!("App controller error: {}", e);
                    }
                }
            });
            (
                Some(ControllerTasks {
                    dashboard,
                    app,
                    app_controller,
                }),
                app_addr.port(),
            )
        }
        None => (None, 0),
    };

    // No SOCKS5 / HTTP loopback listener — tun2socks dispatches every flow
    // through `meow_tunnel::tcp::handle_tcp` in-process (same path as
    // meow-ios). The `listeners.*` block in user configs is intentionally
    // ignored on Android.

    logging::bridge_log("start_engine_async: all tasks spawned");
    tcp_policy.commit();
    startup_logs.commit();
    meow_common::logbook::engine_started(&config_source);
    Ok((
        EngineState {
            tunnel,
            host_resolver_lease,
            tun_ipv6,
            live_dns,
            proxy_providers,
            outbound_reset: Arc::default(),
            #[cfg(any(test, all(target_os = "android", feature = "zerotier")))]
            direct_dns_path: Arc::default(),
            controllers,
        },
        app_port,
    ))
}

// ---------------------------------------------------------------------------
// JNI entry points
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeInit(
    _env: JNIEnv,
    _class: JClass,
) {
    logging::init_android_logger();
    logging::bridge_log("nativeInit: android logger initialized");
    // Process-wide engine policy, set before any config load (engine start
    // in `:vpn`, validation in the UI process):
    //  * tun2socks names each flow's owner (owner.rs), so PROCESS-NAME / UID
    //    rules stay live; their liveness is fixed when rules are built.
    //  * A provider feed must not hold the VPN start: the tunnel only comes
    //    up once the config has loaded (and with "Block connections without
    //    VPN" no fetch can succeed before then). Uncached providers get this
    //    long; stragglers land in the background, failures retry there.
    meow_common::process_lookup::enable_inbound_process_info();
    meow_config::set_provider_fetch_deadline(Some(PROVIDER_FETCH_DEADLINE));
}

/// How long a config load waits for provider downloads with no cache.
const PROVIDER_FETCH_DEADLINE: std::time::Duration = std::time::Duration::from_secs(3);

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeSetHomeDir(
    mut env: JNIEnv,
    _class: JClass,
    dir: JString,
) {
    let dir_str: String = env.get_string(&dir).map(|s| s.into()).unwrap_or_default();
    logging::bridge_log(&format!("nativeSetHomeDir: {}", dir_str));
    if dir_str.is_empty() {
        *HOME_DIR.lock() = None;
    } else {
        // meow-config resolves geodata at `$XDG_CONFIG_HOME/meow/Country.mmdb`.
        // Our home dir is `.../no_backup/meow`, so XDG_CONFIG_HOME is its
        // parent. Set it here (not only in start_engine) so config validation
        // — used by the YAML editor and config import before any VPN start —
        // can load the bundled GeoIP DB instead of failing on the default
        // relative `./meow/Country.mmdb` path.
        if let Some(parent) = std::path::Path::new(&dir_str).parent() {
            std::env::set_var("XDG_CONFIG_HOME", parent);
        }
        *HOME_DIR.lock() = Some(dir_str);
    }
}

/// Drains and returns the buffered engine log lines as a single newline-joined
/// string (empty if none pending). Kotlin splits it back into a list for the
/// logs screen. Safe to call whether or not the engine is running.
#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeGetLogs(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let joined = drain_log_buffer().join("\n");
    env.new_string(joined)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeStartEngine(
    mut env: JNIEnv,
    _class: JClass,
    addr: JString,
    dashboard_secret: JString,
    mode: JString,
    dns: JString,
    profile_id: jlong,
    capability: JString,
    source_dns_requires_builtin: jni::sys::jboolean,
    nameserver_policy: JString,
    transition: jlong,
    recovery: jni::sys::jboolean,
) -> jint {
    let mut read =
        |value: &JString| -> String { env.get_string(value).map(String::from).unwrap_or_default() };
    let dns = read(&dns);
    let settings = engine::DnsUpstreams::decode_scoped(&dns)
        .map_err(|_| anyhow::Error::from(dns_override::DnsIssue::InvalidSettings))
        .and_then(|(settings, owner)| {
            settings.check_android_support()?;
            settings.require_scope(owner, profile_id)?;
            let policy = nameserver_policy_override::NameserverPolicyOverride::decode(&read(
                &nameserver_policy,
            ))
            .map_err(|_| anyhow::Error::from(dns_override::DnsIssue::InvalidSettings))?;
            let prepared = if transition > 0 && policy.uses_prepared_geoip() {
                let key = fallback_geoip::ActivationKey {
                    profile: profile_id,
                    mode: settings.clone(),
                    policy: policy.clone(),
                };
                Some(fallback_geoip::transition_reader(
                    transition,
                    &key,
                    recovery != jni::sys::JNI_FALSE,
                    true,
                )?)
            } else {
                None
            };
            Ok((settings, policy, prepared))
        });
    match settings {
        Ok((settings, policy, prepared)) => start_engine_with_prepared_policy(
            Some(ControllerConfig {
                dashboard_addr: read(&addr),
                dashboard_secret: read(&dashboard_secret),
                capability: read(&capability),
            }),
            parse_mode_override(&read(&mode)),
            settings,
            profile_id,
            source_dns_requires_builtin != jni::sys::JNI_FALSE,
            policy,
            prepared,
        ),
        Err(error) => {
            set_error(error.to_string());
            -1
        }
    }
}

#[cfg(any(test, all(target_os = "android", feature = "zerotier")))]
fn direct_dns_path_for_run(
    owner: Option<(
        &app_controller::AppController,
        &Arc<tun_egress::direct_dns::RunPath>,
    )>,
    run_ticket: &[u8],
) -> Option<Arc<tun_egress::direct_dns::RunPath>> {
    let (controller, path) = owner?;
    controller.matches_run(run_ticket).then(|| Arc::clone(path))
}

#[cfg(any(test, all(target_os = "android", feature = "zerotier")))]
fn advance_direct_dns_for_run(run_ticket: &str, revision: u64, available: bool) -> bool {
    let path = {
        let engine = ENGINE.lock();
        let owner = engine.as_ref().and_then(|state| {
            Some((
                state.controllers.as_ref()?.app_controller.as_ref(),
                &state.direct_dns_path,
            ))
        });
        direct_dns_path_for_run(owner, run_ticket.as_bytes())
    };
    path.is_some_and(|path| path.advance(revision, available))
}

/// Notification exclusively for raw DIRECT DNS delivery.
#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeAdvanceDirectDnsForRun(
    mut env: JNIEnv,
    _class: JClass,
    run_ticket: JString,
    revision: jni::sys::jlong,
    available: jboolean,
) -> jboolean {
    #[cfg(all(target_os = "android", feature = "zerotier"))]
    {
        let Ok(run_ticket) = env.get_string(&run_ticket) else {
            return JNI_FALSE;
        };
        let Ok(revision) = u64::try_from(revision) else {
            return JNI_FALSE;
        };
        if advance_direct_dns_for_run(
            &run_ticket.to_string_lossy(),
            revision,
            available != JNI_FALSE,
        ) {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    }
    #[cfg(not(all(target_os = "android", feature = "zerotier")))]
    {
        // Lite has no raw DIRECT DNS path; network observation stays usable.
        let _ = (&mut env, run_ticket, revision, available);
        JNI_TRUE
    }
}

fn parse_mode_override(raw: &str) -> Option<TunnelMode> {
    if raw.is_empty() {
        return None;
    }
    match raw.parse() {
        Ok(mode) => Some(mode),
        Err(e) => {
            logging::bridge_log(&format!("nativeStartEngine: ignoring route mode: {e}"));
            None
        }
    }
}

#[cfg(target_os = "android")]
fn android_engine_authorized(state: &EngineState, header: &str) -> bool {
    header.strip_prefix("Meow-Run ").is_some_and(|ticket| {
        state
            .controllers
            .as_ref()
            .is_some_and(|controllers| controllers.app_controller.matches_run(ticket.as_bytes()))
    })
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeStopEngine(
    mut env: JNIEnv,
    _class: JClass,
    run_ticket: JString,
) -> jboolean {
    #[cfg(target_os = "android")]
    let mut lifecycle = ANDROID_TUN_LIFECYCLE.lock();
    #[cfg(target_os = "android")]
    {
        let ticket = env
            .get_string(&run_ticket)
            .ok()
            .map(|s| s.to_string_lossy().into_owned());
        let engine = ENGINE.lock();
        let Some(engine) = engine.as_ref() else {
            return JNI_TRUE;
        };
        // A superseded run is already retired; acknowledge only its cleanup.
        if !ticket
            .as_deref()
            .is_some_and(|ticket| android_engine_authorized(engine, ticket))
        {
            return JNI_TRUE;
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = (&mut env, run_ticket);
    if stop_engine() {
        #[cfg(target_os = "android")]
        {
            *lifecycle = None;
        }
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

fn stop_engine() -> bool {
    // A probe holds a route snapshot, so it would keep dialing through the
    // stopped engine's proxies until its own budget ran out.
    probe::cancel_all();
    if !tun2socks::stop() {
        // The same worker handle is retained for a later join. Keep its
        // native engine and socket owner alive until shutdown is confirmed.
        return false;
    }
    protect::clear();
    owner::clear();
    let mut engine = ENGINE.lock();
    if let Some(state) = engine.as_ref() {
        // A queued reset can still own the old Tunnel, but not the shared
        // DNS pools or logbook once the next run may start.
        state.outbound_reset.retire();
        #[cfg(any(test, all(target_os = "android", feature = "zerotier")))]
        state.direct_dns_path.retire();
    }
    // Under the lock: a start or a DNS switch (`live_dns`) still running
    // would otherwise install its resolver after this.
    *DNS_RESOLVER.write() = None;
    if let Some(state) = engine.take() {
        // The TUN stop above acknowledged shutdown. Revoke this run before
        // joining its controller tasks, so a late publish cannot re-install
        // its hook, and keep ENGINE held until teardown has finished.
        drop(state.host_resolver_lease);
        if let Some(controllers) = &state.controllers {
            controllers.app_controller.stop();
        }
        // What the connections carried since the last minute's flush, while
        // the tunnel still holds them.
        meow_common::traffic_ledger::flush();
        // Ends the tun2socks UDP reply readers now rather than at their next
        // idle check.
        state.tunnel.close_all_udp_sessions();
        // Join both accept loops while holding ENGINE so the next start sees
        // neither old listener. The private gate also revokes accepted sockets.
        if let Some(controllers) = state.controllers {
            controllers.app.abort();
            controllers.dashboard.abort();
            get_runtime().block_on(async {
                let _ = tokio::join!(controllers.app, controllers.dashboard);
            });
        }
        meow_common::logbook::engine_stopped(meow_common::logbook::Stop::Requested("app"));
    }
    log_level::reset();
    true
}

#[cfg(all(target_os = "android", feature = "zerotier"))]
#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_ZeroTierNative_nativeInspectMoon(
    env: JNIEnv,
    _class: JClass,
    input: jni::objects::JByteArray,
) -> jni::sys::jstring {
    if env
        .get_array_length(&input)
        .map_or(true, |n| !(1..=16_384).contains(&n))
    {
        return std::ptr::null_mut();
    }
    env.convert_byte_array(input)
        .ok()
        .and_then(|bytes| zerotier::moon_id(&bytes))
        .and_then(|world| env.new_string(format!("{world:016x}")).ok())
        .map_or(std::ptr::null_mut(), JString::into_raw)
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeStartTun2Socks(
    mut env: JNIEnv,
    _class: JClass,
    vpn_service: JObject,
    fd: jint,
    dns_port: jint,
    overlay_root: JString,
    overlay_settings: JString,
    block_app_udp443: jboolean,
    run_ticket: JString,
    attachment: i64,
) -> jint {
    logging::bridge_log(&format!(
        "nativeStartTun2Socks: fd={}, dns={}",
        fd, dns_port
    ));

    if fd < 0 {
        set_error("invalid file descriptor".to_string());
        return -1;
    }

    #[cfg(target_os = "android")]
    let mut lifecycle = ANDROID_TUN_LIFECYCLE.lock();
    #[cfg(not(target_os = "android"))]
    let _ = (run_ticket, attachment);
    #[cfg(target_os = "android")]
    let mut retirement_pending = false;
    #[cfg(not(target_os = "android"))]
    let retirement_pending = false;
    #[cfg(target_os = "android")]
    let start = (|| -> Result<(), String> {
        if attachment <= 0 || lifecycle.is_some() {
            return Err("invalid or still-owned TUN attachment".into());
        }
        let ticket: String = env
            .get_string(&run_ticket)
            .map_err(|_| "invalid TUN attachment owner")?
            .into();
        let direct_dns_path = {
            let engine = ENGINE.lock();
            let state = engine
                .as_ref()
                .filter(|state| android_engine_authorized(state, &ticket))
                .ok_or("native engine does not own this TUN attachment")?;
            #[cfg(feature = "zerotier")]
            {
                Arc::clone(&state.direct_dns_path)
            }
            #[cfg(not(feature = "zerotier"))]
            {
                let _ = state;
            }
        };
        #[cfg(not(feature = "zerotier"))]
        let _ = direct_dns_path;
        let json: String = env
            .get_string(&overlay_settings)
            .map_err(|_| "invalid TUN session settings")?
            .into();
        #[cfg(feature = "zerotier")]
        let (root, config, meow_enabled, dns_hijacking) = {
            let root: String = env
                .get_string(&overlay_root)
                .map_err(|e| e.to_string())?
                .into();
            let (config, meow_enabled, dns_hijacking) =
                zerotier_config::parse_session(json.as_bytes())?;
            (root, config, meow_enabled, dns_hijacking)
        };
        #[cfg(not(feature = "zerotier"))]
        let dns_hijacking = {
            let _ = overlay_root;
            tun2socks::parse_lite_session(json.as_bytes())?
        };
        // Capture this exact service instance, not a process-global pointer
        // that a newer session can replace while the old task exits.
        let report_exit = env.get_java_vm().ok().and_then(|jvm| {
            env.new_global_ref(&vpn_service).ok().map(|service| {
                Box::new(move |code: i32| {
                    if let Ok(mut env) = jvm.attach_current_thread() {
                        if env
                            .call_method(
                                service.as_obj(),
                                "recordUnexpectedTunExit",
                                "(JI)V",
                                &[
                                    jni::objects::JValue::Long(attachment),
                                    jni::objects::JValue::Int(code),
                                ],
                            )
                            .is_err()
                        {
                            let _ = env.exception_clear();
                        }
                    }
                }) as Box<dyn FnOnce(i32) + Send>
            })
        });
        tun2socks::start_android(
            fd,
            block_app_udp443 != JNI_FALSE,
            dns_hijacking,
            #[cfg(feature = "zerotier")]
            config.map(|config| (root.into(), config)),
            report_exit,
            #[cfg(feature = "zerotier")]
            meow_enabled,
            &mut retirement_pending,
            || {
                // A rejected start must not replace either active app hook.
                protect::install(
                    &env,
                    &vpn_service,
                    #[cfg(feature = "zerotier")]
                    direct_dns_path,
                )
                .map_err(|e| format!("install VpnService socket protector: {e}"))?;
                owner::install(&mut env, &vpn_service);
                Ok(())
            },
        )
    })();
    #[cfg(not(target_os = "android"))]
    let start = {
        owner::install(&mut env, &vpn_service); // host stub
        let _ = (overlay_root, overlay_settings);
        tun2socks::start_with_packet_policy(
            fd,
            block_app_udp443 != JNI_FALSE,
            tun2socks::DnsHijackPolicy::default(),
        )
    };
    #[cfg(target_os = "android")]
    if start.is_ok() || retirement_pending {
        *lifecycle = Some(attachment);
    }
    match start {
        Ok(()) => {
            logging::bridge_log("nativeStartTun2Socks: started successfully");
            0
        }
        Err(e) => {
            logging::bridge_log(&format!("nativeStartTun2Socks: ERROR: {}", e));
            set_error(e);
            if retirement_pending {
                -2
            } else {
                -1
            }
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeOwnsTunAttachment(
    mut env: JNIEnv,
    _class: JClass,
    run_ticket: JString,
    attachment: i64,
) -> jboolean {
    #[cfg(target_os = "android")]
    {
        let Ok(ticket) = env.get_string(&run_ticket) else {
            return JNI_FALSE;
        };
        let ticket = ticket.to_string_lossy();
        let lifecycle = ANDROID_TUN_LIFECYCLE.lock();
        let engine = ENGINE.lock();
        if lifecycle.unwrap_or(0) == attachment
            && engine
                .as_ref()
                .is_some_and(|state| android_engine_authorized(state, &ticket))
        {
            return JNI_TRUE;
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = (&mut env, run_ticket, attachment);
    JNI_FALSE
}

/// Stops only raw packet forwarding. The engine, protected sockets,
/// controller API, fake-IP and selector state do not belong to the TUN fd.
#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeStopTun2Socks(
    mut env: JNIEnv,
    _class: JClass,
    run_ticket: JString,
    attachment: i64,
) -> jboolean {
    #[cfg(target_os = "android")]
    let mut lifecycle = ANDROID_TUN_LIFECYCLE.lock();
    #[cfg(target_os = "android")]
    {
        let Ok(ticket) = env.get_string(&run_ticket) else {
            return JNI_FALSE;
        };
        let ticket = ticket.to_string_lossy();
        let engine = ENGINE.lock();
        if !engine
            .as_ref()
            .is_some_and(|state| android_engine_authorized(state, &ticket))
            || lifecycle.unwrap_or(0) != attachment
        {
            return JNI_FALSE;
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = (&mut env, run_ticket, attachment);
    if tun2socks::stop() {
        #[cfg(target_os = "android")]
        {
            *lifecycle = None;
        }
        #[cfg(all(target_os = "android", feature = "zerotier"))]
        protect::detach_direct_dns();
        // UDP NAT entries belong to the old TUN readers. Close those sessions
        // so the new forwarding generation doesn't reuse pending replies.
        if let Some(engine) = ENGINE.lock().as_ref() {
            engine.tunnel.close_all_udp_sessions();
        }
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[cfg(all(target_os = "android", feature = "zerotier"))]
#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_ZeroTierNative_nativeApplyZeroTier(
    mut env: JNIEnv,
    _class: JClass,
    overlay_root: JString,
    overlay_settings: JString,
) -> jint {
    use tun2socks::OverlayApplyError::{NotApplied, OutcomeUnknown};
    let result = (|| {
        let root: String = env
            .get_string(&overlay_root)
            .map_err(|e| NotApplied(e.to_string()))?
            .into();
        let json: String = env
            .get_string(&overlay_settings)
            .map_err(|e| NotApplied(e.to_string()))?
            .into();
        let config = zerotier_config::parse(json.as_bytes()).map_err(|e| NotApplied(e.into()))?;
        tun2socks::apply_overlay(config.map(|config| (root.into(), config)))
    })();
    match result {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(OutcomeUnknown) => {
            set_error("ZeroTier apply outcome unknown; reconnect before retrying".into());
            -2
        }
        Err(NotApplied(mut err)) => {
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
                err = "invalid ZeroTier JNI input".into();
            }
            set_error(err);
            -1
        }
    }
}

#[cfg(all(target_os = "android", feature = "zerotier"))]
#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_ZeroTierNative_nativeSetMeowForwarding(
    _env: JNIEnv,
    _class: JClass,
    enabled: jboolean,
) -> jint {
    match tun2socks::set_meow_forwarding(enabled != JNI_FALSE) {
        Ok(()) => 0,
        Err(err) => {
            set_error(err.into());
            -1
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeIsRunning(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    if ENGINE.lock().is_some() {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeGetUploadTraffic(
    _env: JNIEnv,
    _class: JClass,
) -> jlong {
    let engine = ENGINE.lock();
    match engine.as_ref() {
        Some(state) => state.tunnel.statistics().snapshot().0,
        None => 0,
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeGetDownloadTraffic(
    _env: JNIEnv,
    _class: JClass,
) -> jlong {
    let engine = ENGINE.lock();
    match engine.as_ref() {
        Some(state) => state.tunnel.statistics().snapshot().1,
        None => 0,
    }
}

#[cfg(test)]
fn validate_effective_config(yaml: &str, mode: &engine::DnsUpstreams) -> anyhow::Result<()> {
    validate_effective_config_with_policy(yaml, mode, &Default::default())
}

fn validate_effective_config_with_policy(
    yaml: &str,
    mode: &engine::DnsUpstreams,
    policy: &nameserver_policy_override::NameserverPolicyOverride,
) -> anyhow::Result<()> {
    mode.check_android_support()?;
    // The core's offline flag is process-wide. Validation runs in the
    // app process; holding ENGINE also prevents a same-process caller
    // from starting a serving resolver under this flag.
    let engine = ENGINE.lock();
    anyhow::ensure!(
        engine.is_none(),
        "Cannot validate while the engine is running in this process"
    );
    struct Offline;
    impl Drop for Offline {
        fn drop(&mut self) {
            meow_config::set_offline_validate(false);
        }
    }
    meow_config::set_offline_validate(true);
    let _offline = Offline;
    let prepared = if policy.uses_prepared_geoip() {
        Some(get_runtime().block_on(fallback_geoip::prepare())?)
    } else {
        None
    };
    let prepared = prepared.as_ref();
    let load = engine::load_profile_with_policy(yaml, mode, policy, |stripped| {
        Box::pin(async move {
            if let Some(reader) = prepared {
                let raw = meow_config::parse_raw_yaml(&stripped)?;
                meow_config::build_config_with_fallback_geoip(raw, None, reader).await
            } else {
                meow_config::load_config_from_str(&stripped).await
            }
        })
    });
    let loaded = get_runtime().block_on(load)?;
    mode.check_targets(|name| loaded.config.proxies.get(name).map(Arc::as_ref))?;
    mode.check_resolver(&loaded.config.dns.resolver)
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeValidateConfig(
    mut env: JNIEnv,
    _class: JClass,
    yaml: JString,
    dns: JString,
    nameserver_policy: JString,
) -> jint {
    let yaml: String = env.get_string(&yaml).map(|s| s.into()).unwrap_or_default();
    let dns: String = env.get_string(&dns).map(|s| s.into()).unwrap_or_default();
    let wire: String = env
        .get_string(&nameserver_policy)
        .map(|s| s.into())
        .unwrap_or_default();
    let validate = || {
        let (mode, _) = engine::DnsUpstreams::decode_scoped(&dns)
            .map_err(|_| dns_override::DnsIssue::InvalidSettings)?;
        let policy = nameserver_policy_override::NameserverPolicyOverride::decode(&wire)
            .map_err(|_| dns_override::DnsIssue::InvalidSettings)?;
        validate_effective_config_with_policy(&yaml, &mode, &policy)
    };
    match validate() {
        Ok(()) => 0,
        Err(e) => {
            set_error(format!("validate config: {}", e));
            -1
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeValidateProfileStructure(
    mut env: JNIEnv,
    _class: JClass,
    yaml: JString,
) -> jint {
    let yaml: String = env.get_string(&yaml).map(|s| s.into()).unwrap_or_default();
    match engine::validate_profile_structure(&yaml) {
        Ok(_) => 0,
        Err(e) => {
            set_error(format!("validate config: {}", e));
            -1
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeGetLastError(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let msg = get_error();
    env.new_string(&msg)
        .unwrap_or_else(|_| env.new_string("").unwrap())
        .into_raw()
}

/// Whether `VpnService` routes IPv6 into the TUN for the running engine's
/// profile (see `engine::tun_ipv6`); false when the engine is stopped.
#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeTunIpv6(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    if ENGINE.lock().as_ref().is_some_and(|s| s.tun_ipv6) {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

/// What Settings shows as the engine version; `build.rs` reads the release
/// (or the release plus the commit, for a pin to one) from Cargo.lock.
const ENGINE_VERSION: &str = concat!("meow-rs v", env!("MEOW_RS_VERSION"));

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeVersion(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    env.new_string(ENGINE_VERSION)
        .unwrap_or_else(|_| env.new_string("").unwrap())
        .into_raw()
}

#[cfg(test)]
mod tests {
    use super::ENGINE_VERSION;

    #[test]
    fn advanced_policy_only_changes_on_successful_engine_start() {
        use super::*;
        use meow_common::{dial::tcp_concurrent, ProcessLookupMode};
        use meow_proxy::health::unified_delay;

        let _serial = test_support::SERIAL.lock();
        let root = std::env::temp_dir().join(format!("meow-advanced-start-{}", std::process::id()));
        let home = root.join("meow");
        std::fs::create_dir_all(&home).unwrap();
        *HOME_DIR.lock() = Some(home.to_str().unwrap().into());
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                stop_engine();
                *HOME_DIR.lock() = None;
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root);
        let config = home.join("config.yaml");
        let start =
            |controller| start_engine(controller, None, engine::DnsUpstreams::Builtin, 41, false);
        let write_settings = |settings: &str| {
            std::fs::write(&config, format!("logbook: {{enable: false}}\n{settings}")).unwrap();
        };
        write_settings("unified-delay: true\ntcp-concurrent: false\nfind-process-mode: off\n");
        assert_eq!(start(None), 0, "{}", get_error());
        let current = engine::tunnel().unwrap();
        assert_eq!(current.process_lookup_mode(), ProcessLookupMode::Off);
        assert!(unified_delay());
        assert!(!tcp_concurrent());
        get_runtime().block_on(engine::tests::check_tcp_candidate_scheduling(false));

        write_settings("unified-delay: false\ntcp-concurrent: true\nfind-process-mode: always\n");
        assert_eq!(start(None), -1, "a second start must be rejected");
        assert_eq!(current.process_lookup_mode(), ProcessLookupMode::Off);
        assert!(unified_delay());
        assert!(!tcp_concurrent());
        stop_engine();

        let invalid = ControllerConfig {
            dashboard_addr: "0.0.0.0:0".into(),
            dashboard_secret: "synthetic".into(),
            capability: "ab".repeat(32),
        };
        assert_eq!(start(Some(invalid)), -1);
        assert_eq!(get_error(), "controller must bind to loopback");
        assert!(engine::tunnel().is_none());
        assert!(DNS_RESOLVER.read().is_none());
        assert!(unified_delay());
        assert!(!tcp_concurrent());

        assert_eq!(start(None), 0, "{}", get_error());
        assert_eq!(
            engine::tunnel().unwrap().process_lookup_mode(),
            ProcessLookupMode::Always
        );
        assert!(!unified_delay());
        assert!(tcp_concurrent());
        get_runtime().block_on(engine::tests::check_tcp_candidate_scheduling(true));
        stop_engine();

        write_settings("find-process-mode: strict\n");
        assert_eq!(start(None), 0, "{}", get_error());
        assert_eq!(
            engine::tunnel().unwrap().process_lookup_mode(),
            ProcessLookupMode::Always
        );
        assert!(!unified_delay());
        assert!(tcp_concurrent());
    }

    #[test]
    fn host_resolver_lease_keeps_failed_and_retired_runs_from_publishing() {
        use super::*;

        let _serial = test_support::SERIAL.lock();
        let root = std::env::temp_dir().join(format!("meow-resolver-lease-{}", std::process::id()));
        let home = root.join("meow");
        std::fs::create_dir_all(&home).unwrap();
        *HOME_DIR.lock() = Some(home.to_str().unwrap().into());
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                stop_engine();
                *HOME_DIR.lock() = None;
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root);
        std::fs::write(
            home.join("config.yaml"),
            "logbook: {enable: false}\nrules: ['MATCH,DIRECT']\n",
        )
        .unwrap();

        let start = || start_engine(None, None, engine::DnsUpstreams::Builtin, 51, false);
        assert_eq!(start(), 0, "{}", get_error());
        let stale = engine::tunnel().unwrap();
        let first = meow_common::host_resolver().unwrap();
        let replacement: Arc<dyn meow_common::HostResolver> = Arc::new(
            meow_dns::ResolverHostHook::new_with_proxy_resolver(stale.resolver(), None),
        );
        stale.publish_host_resolver(Some(Arc::clone(&replacement)));
        assert!(Arc::ptr_eq(
            &meow_common::host_resolver().unwrap(),
            &replacement
        ));

        assert!(stop_engine());
        assert!(DNS_RESOLVER.read().is_none());
        assert!(meow_common::host_resolver().is_none());
        stale.publish_host_resolver(Some(Arc::clone(&replacement)));
        assert!(meow_common::host_resolver().is_none());

        let foreign = meow_common::HostResolverLease::claim(Arc::clone(&first)).unwrap();
        assert_eq!(start(), -1, "a foreign resolver owner must not be replaced");
        assert!(engine::tunnel().is_none());
        assert!(DNS_RESOLVER.read().is_none());
        assert!(Arc::ptr_eq(&meow_common::host_resolver().unwrap(), &first));
        drop(foreign);

        assert_eq!(start(), 0, "{}", get_error());
        let current = meow_common::host_resolver().unwrap();
        assert!(!Arc::ptr_eq(&current, &replacement));
        stale.publish_host_resolver(None);
        stale.publish_host_resolver(Some(replacement));
        assert!(Arc::ptr_eq(
            &meow_common::host_resolver().unwrap(),
            &current
        ));
    }

    #[test]
    fn direct_dns_capability_selects_only_the_current_owner_without_listeners() {
        use super::*;
        let old_ticket = "a".repeat(64);
        let current_ticket = "b".repeat(64);
        let old = app_controller::AppController::new(old_ticket.clone()).unwrap();
        let current = app_controller::AppController::new(current_ticket.clone()).unwrap();
        let old_path = Arc::new(tun_egress::direct_dns::RunPath::default());
        let current_path = Arc::new(tun_egress::direct_dns::RunPath::default());

        assert!(direct_dns_path_for_run(None, old_ticket.as_bytes()).is_none());
        let previous = direct_dns_path_for_run(Some((&old, &old_path)), old_ticket.as_bytes())
            .expect("the previous capability resolves only its previous owner");
        assert!(Arc::ptr_eq(&previous, &old_path));
        assert!(
            direct_dns_path_for_run(Some((&current, &current_path)), old_ticket.as_bytes())
                .is_none()
        );
        let selected =
            direct_dns_path_for_run(Some((&current, &current_path)), current_ticket.as_bytes())
                .expect("the current capability resolves its owner");
        assert!(Arc::ptr_eq(&selected, &current_path));
        assert!(!Arc::ptr_eq(&selected, &previous));
    }

    #[test]
    fn direct_dns_notice_is_restricted_to_one_engine_run() {
        use super::*;
        let _serial = test_support::SERIAL.lock();
        let root =
            std::env::temp_dir().join(format!("meow-direct-dns-notice-{}", std::process::id()));
        let home = root.join("meow");
        std::fs::create_dir_all(&home).unwrap();
        *HOME_DIR.lock() = Some(home.to_str().unwrap().into());
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                stop_engine();
                *HOME_DIR.lock() = None;
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root);
        std::fs::write(
            home.join("config.yaml"),
            "logbook: {enable: false}\nrules: ['MATCH,DIRECT']\n",
        )
        .unwrap();
        let current = "a".repeat(64);
        let stale = "b".repeat(64);
        let port = start_engine(
            Some(ControllerConfig {
                dashboard_addr: "127.0.0.1:0".into(),
                dashboard_secret: "fixture".into(),
                capability: current.clone(),
            }),
            None,
            engine::DnsUpstreams::Builtin,
            51,
            false,
        );
        assert!(port > 0, "{}", get_error());
        assert!(!advance_direct_dns_for_run(&stale, 3, false));
        assert!(advance_direct_dns_for_run(&current, 3, true));
        assert!(!advance_direct_dns_for_run(&current, 2, false));
        let path = Arc::clone(&ENGINE.lock().as_ref().unwrap().direct_dns_path);
        let attachment = Arc::new(tun_egress::direct_dns::Epoch::default());
        assert!(path.attach(&attachment));
        assert_eq!(path.capture(&attachment).unwrap().0, 3);
        assert!(stop_engine());
        assert!(!advance_direct_dns_for_run(&current, 4, true));
        assert!(!path.advance(5, true));
        assert!(attachment.capture().is_none());
    }

    #[test]
    fn the_engine_version_identifies_the_pinned_fork() {
        let version = ENGINE_VERSION.strip_prefix("meow-rs v").unwrap();
        let kernel =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../../vendor/meow-rs");
        assert!(kernel.join("crates/meow-tunnel/Cargo.toml").is_file());
        let published_version = include_str!("../Cargo.lock")
            .split("[[package]]")
            .find(|package| package.contains("\nname = \"meow-tunnel\"\n"))
            .and_then(|package| {
                package
                    .lines()
                    .find_map(|line| line.strip_prefix("version = "))
            })
            .map(|field| field.trim_matches('"'))
            .unwrap();
        if kernel.join(".git").exists() {
            let result = std::process::Command::new("git")
                .arg("-C")
                .arg(&kernel)
                .args(["rev-parse", "--verify", "HEAD"])
                .output()
                .unwrap();
            assert!(result.status.success(), "{result:?}");
            let pinned = std::str::from_utf8(&result.stdout).unwrap().trim();
            let (printed_version, printed_revision) = version.split_once('+').unwrap();
            assert_eq!(printed_version, published_version);
            assert!(printed_revision.len() >= 7 && pinned.starts_with(printed_revision));
        } else {
            assert_eq!(version, published_version);
        }
    }
}
