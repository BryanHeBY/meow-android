//! Android JNI adapter for the versioned MeowZ release C ABI.

macro_rules! core_jni {
    (fn $name:ident($($args:tt)*) $(-> $result:ty)? $body:block) => {
        #[allow(non_snake_case)]
        #[export_name = concat!("Java_io_github_bryanheby_meowz_android_core_MeowzAndroidCore_", stringify!($name))]
        pub extern "system" fn $name($($args)*) $(-> $result)? $body
    }
}

mod configuration_override;
mod diagnostics;
mod dns_override;
mod fallback_geoip;
mod ffi;
mod history;
mod host;
mod ip_info;
mod live_dns;
mod log_level;
mod logging;
mod nameserver_policy_override;
#[cfg(feature = "zerotier")]
mod overlay;
mod owner;
mod probe_ffi;
mod profile;

use anyhow::{bail, ensure, Context, Result};
use dns_override::{DnsIssue, DnsUpstreams};
use ffi::*;
use jni::{
    objects::{JClass, JObject, JString},
    sys::{jboolean, jint, jlong, jstring, JNI_ERR, JNI_FALSE, JNI_VERSION_1_6},
    JNIEnv,
};
use parking_lot::Mutex;
use serde_yaml::Value;
use std::{
    ffi::{c_void, CStr},
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::Path,
    ptr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

const READY_MS: u32 = 15_000;
const STOP_MS: u32 = 3_000;

static HOME_DIR: Mutex<Option<String>> = Mutex::new(None);
static RUN: Mutex<Option<Run>> = Mutex::new(None);
static LAST_ERROR: Mutex<String> = Mutex::new(String::new());

pub(crate) fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("meowz-android")
            .build()
            .expect("start Android callback runtime")
    })
}

fn read(env: &mut JNIEnv, value: &JString) -> jni::errors::Result<String> {
    env.get_string(value).map(Into::into)
}

fn string(env: &JNIEnv, value: impl AsRef<str>) -> jstring {
    env.new_string(value)
        .map_or(ptr::null_mut(), |s| s.into_raw())
}

fn error_status(result: Result<()>) -> jint {
    result.map_or_else(
        |error| {
            *LAST_ERROR.lock() = error.to_string();
            -1
        },
        |()| 0,
    )
}

fn home() -> Result<String> {
    HOME_DIR
        .lock()
        .clone()
        .context("Android data directory is unavailable")
}

#[no_mangle]
pub extern "system" fn JNI_OnLoad(_vm: *mut jni::sys::JavaVM, _reserved: *mut c_void) -> jint {
    let capabilities = MEOWZ_CAP_FD
        | MEOWZ_CAP_CONFIG_DIAGNOSTICS
        | MEOWZ_CAP_DNS_UPDATE
        | MEOWZ_CAP_RAW_DNS
        | MEOWZ_CAP_HISTORY
        | MEOWZ_CAP_NETWORK_EVENTS
        | MEOWZ_CAP_CONNECTION_OWNER
        | MEOWZ_CAP_DASHBOARD_CONTROLLER
        | MEOWZ_CAP_DNS_VALIDATION
        | MEOWZ_CAP_RUNTIME_PROBES;
    let compatible = unsafe {
        meowz_abi_version() >> 16 == 1
            && meowz_capabilities() & u64::from(capabilities) == u64::from(capabilities)
    };
    #[cfg(feature = "zerotier")]
    let compatible = compatible && overlay::api().is_some();
    if compatible {
        JNI_VERSION_1_6
    } else {
        JNI_ERR
    }
}

struct Run {
    engine: *mut meowz_engine,
    host: Arc<host::Host>,
    credential: String,
    port: u16,
    started: bool,
    published: bool,
    ipv6: bool,
    attachment: Option<Attachment>,
    #[cfg(feature = "zerotier")]
    overlay: Option<overlay::Node>,
    dns: live_dns::Dns,
    dns_generation: u64,
    network_generation: u64,
    data_dir: String,
    stats: Option<(Instant, i64, i64)>,
}

// The Android control lane holds RUN for all engine/attachment operations.
// Native callbacks only use their retained contexts and never lock RUN.
unsafe impl Send for Run {}

impl Run {
    fn matches(&self, ticket: &str) -> bool {
        let raw = ticket.strip_prefix("Bearer ").unwrap_or(ticket);
        bool::from(raw.as_bytes().ct_eq(self.credential.as_bytes()))
    }

    fn ready(&self) -> bool {
        self.published && unsafe { meowz_engine_wait_ready(self.engine, 0) } == OK
    }

    fn stop_attachment(&mut self) -> bool {
        let Some(attachment) = self.attachment.as_ref() else {
            return true;
        };
        attachment.context.notify.store(false, Ordering::Release);
        #[cfg(feature = "zerotier")]
        if let Some(node) = &self.overlay {
            node.invalidate_direct();
        }
        let retired = unsafe {
            meowz_attachment_request_stop(attachment.handle) == OK
                && meowz_attachment_wait_stopped(attachment.handle, STOP_MS) != TIMEOUT
                && meowz_attachment_destroy(attachment.handle) == OK
        };
        if retired {
            self.attachment = None;
        }
        retired
    }

    fn stop(&mut self) -> bool {
        if !self.stop_attachment() {
            return false;
        }
        #[cfg(feature = "zerotier")]
        if self.overlay.as_mut().is_some_and(|node| !node.destroy()) {
            return false;
        }
        #[cfg(feature = "zerotier")]
        {
            self.overlay = None;
        }
        let code = unsafe { meowz_engine_request_stop(self.engine) };
        if code != OK {
            return false;
        }
        if self.started && unsafe { meowz_engine_wait_stopped(self.engine, STOP_MS) } == TIMEOUT {
            return false;
        }
        unsafe { meowz_engine_destroy(self.engine) == OK }
    }

    fn controller(&self, method: &str, path: &str) -> Result<String> {
        let mut socket = TcpStream::connect_timeout(
            &SocketAddr::from((Ipv4Addr::LOCALHOST, self.port)),
            Duration::from_millis(400),
        )?;
        socket.set_read_timeout(Some(Duration::from_millis(750)))?;
        socket.set_write_timeout(Some(Duration::from_millis(750)))?;
        write!(socket, "{method} {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n", self.credential)?;
        let mut response = String::new();
        socket.take(8 * 1024 * 1024).read_to_string(&mut response)?;
        let (head, body) = response
            .split_once("\r\n\r\n")
            .context("Incomplete controller response")?;
        ensure!(
            head.split_whitespace()
                .nth(1)
                .is_some_and(|code| code.starts_with('2')),
            "MeowZ controller request failed"
        );
        Ok(body.to_owned())
    }

    fn traffic(&mut self) -> (i64, i64) {
        if let Some((instant, upload, download)) = self.stats {
            if instant.elapsed() < Duration::from_millis(500) {
                return (upload, download);
            }
        }
        let counters = self
            .controller("GET", "/connections")
            .and_then(|json| Ok(serde_json::from_str::<serde_json::Value>(&json)?));
        if let Ok(json) = counters {
            let upload = json["uploadTotal"].as_i64().unwrap_or_default();
            let download = json["downloadTotal"].as_i64().unwrap_or_default();
            self.stats = Some((Instant::now(), upload, download));
        }
        self.stats
            .map_or((0, 0), |(_, upload, download)| (upload, download))
    }
}

struct Attachment {
    handle: *mut meowz_attachment,
    context: Box<AttachmentContext>,
}

struct AttachmentContext {
    host: Arc<host::Host>,
    id: i64,
    notify: AtomicBool,
}

unsafe extern "C" fn attach_exit(context: *mut c_void, code: meowz_status) {
    let attachment = unsafe { &*context.cast::<AttachmentContext>() };
    if attachment.notify.swap(false, Ordering::AcqRel) {
        attachment.host.tun_exit(attachment.id, code);
    }
}

struct StartOptions {
    dashboard_addr: String,
    dashboard_secret: String,
    route_mode: String,
    profile_id: i64,
    credential: String,
    source_dns_requires_builtin: bool,
    transition: i64,
    recovery: bool,
}

fn start(options: StartOptions, mut dns: live_dns::Dns, host: Arc<host::Host>) -> Result<u16> {
    let mut slot = RUN.lock();
    ensure!(slot.is_none(), "MeowZ is already running or still stopping");
    let home = home()?;
    let source = std::fs::read_to_string(Path::new(&home).join("config.yaml"))?;
    let ((mut yaml, profile_dns), ipv6) = profile::parse_on_stack(&source, |source| {
        let prepared = profile::prepare(source, &dns.mode, &dns.policy)?;
        let ipv6 = prepared
            .0
            .get("ipv6")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        Ok::<_, anyhow::Error>((prepared, ipv6))
    })??;
    if !options.route_mode.is_empty() {
        ensure!(
            matches!(options.route_mode.as_str(), "rule" | "global" | "direct"),
            "Invalid route mode"
        );
        yaml.insert("mode".into(), options.route_mode.into());
    }
    // Legacy Android always asks the platform owner lookup in strict mode.
    if yaml.get("find-process-mode").is_none_or(|value| {
        value
            .as_str()
            .is_some_and(|mode| mode.eq_ignore_ascii_case("strict"))
    }) {
        yaml.insert("find-process-mode".into(), "always".into());
    }
    dns.profile_dns = profile_dns;
    dns.source_dns_requires_builtin = options.source_dns_requires_builtin;
    dns.profile_id = options.profile_id;
    if dns.source_dns_requires_builtin && dns.mode != DnsUpstreams::Builtin {
        bail!(DnsIssue::ResolverRejected);
    }
    dns.geoip = dns.reader_for_start(options.transition, options.recovery)?;
    let dashboard = options.dashboard_addr.parse::<SocketAddr>()?;
    ensure!(
        dashboard.ip() == Ipv4Addr::LOCALHOST,
        "Dashboard must bind to IPv4 loopback"
    );
    let secret = yaml
        .get("secret")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(&options.dashboard_secret)
        .to_owned();
    dns.applied_block = yaml
        .get("dns")
        .and_then(Value::as_mapping)
        .cloned()
        .unwrap_or_default();
    let yaml = profile::parse_on_stack("", |_| serde_yaml::to_string(&yaml))??;
    let mut handle = ptr::null_mut();
    let config = meowz_engine_config {
        struct_size: size_of::<meowz_engine_config>() as u32,
        flags: MEOWZ_ENGINE_CONTROLLER,
        yaml: input(&yaml),
        data_dir: input(&home),
        credential: input(&options.credential),
        controller_port: 0,
        context: host::Host::context(&host),
        protect: Some(host::protect),
        dns_start: Some(host::start_hostname),
        dns_cancel: None,
    };
    status(
        unsafe { meowz_engine_create(&config, &mut handle) },
        "Create engine",
    )?;
    let mut run = Run {
        engine: handle,
        host,
        credential: options.credential,
        port: 0,
        started: false,
        published: false,
        ipv6,
        attachment: None,
        #[cfg(feature = "zerotier")]
        overlay: None,
        dns,
        dns_generation: 0,
        network_generation: 0,
        data_dir: home,
        stats: None,
    };
    run.host.install_owner_lookup();
    let ready = (|| {
        status(
            unsafe {
                meowz_engine_set_dashboard_controller(handle, dashboard.port(), input(&secret))
            },
            "Configure dashboard",
        )?;
        status(
            unsafe { meowz_engine_set_connection_owner_lookup(handle, Some(host::owner)) },
            "Configure app owner lookup",
        )?;
        status(
            unsafe { meowz_engine_set_raw_dns(handle, Some(host::start_raw_dns), None) },
            "Configure raw system DNS",
        )?;
        status(
            unsafe {
                meowz_engine_set_dns_validation(
                    handle,
                    profile::dns_flags(&run.dns.mode, &run.dns.policy),
                    run.dns
                        .geoip
                        .as_ref()
                        .map_or(ptr::null(), |reader| reader.as_ptr()),
                )
            },
            "Configure DNS admission",
        )?;
        history::apply_context(&run);
        status(unsafe { meowz_engine_start(handle) }, "Start engine")?;
        run.started = true;
        let ready = unsafe { meowz_engine_wait_ready(handle, READY_MS) };
        if ready != OK {
            if [
                MEOWZ_DNS_GEOIP_UNAVAILABLE,
                MEOWZ_DNS_PROXY_UNAVAILABLE,
                MEOWZ_DNS_PROXY_UDP_UNSUPPORTED,
            ]
            .contains(&(ready as u32))
            {
                bail!(profile::dns_error(ready));
            }
            let message =
                output(|buf, cap, needed| unsafe { meowz_engine_error(handle, buf, cap, needed) })
                    .unwrap_or_default();
            ensure!(
                !message.is_empty(),
                "Engine startup failed (MeowZ status {ready})"
            );
            bail!("{message}");
        }
        status(
            unsafe { meowz_engine_get_controller_port(handle, &mut run.port) },
            "Get app controller port",
        )?;
        run.published = true;
        Ok(run.port)
    })();
    if ready.is_ok() || !run.stop() {
        *slot = Some(run);
    } else {
        owner::clear();
    }
    ready
}

core_jni! { fn nativeInit(_env: JNIEnv, _class: JClass) { logging::init_android_logger(); } }

core_jni! { fn nativeSetHomeDir(mut env: JNIEnv, _class: JClass, dir: JString) {
    if let Ok(dir) = read(&mut env, &dir) { *HOME_DIR.lock() = Some(dir); }
} }

core_jni! {
    fn nativeStartEngine(
        mut env: JNIEnv, _class: JClass, service: JObject, addr: JString, dashboard_secret: JString,
        mode: JString, dns: JString, profile_id: jlong, capability: JString,
        source_dns_requires_builtin: jboolean, nameserver_policy: JString,
        transition: jlong, recovery: jboolean,
    ) -> jint {
        let result = (|| {
            let options = StartOptions {
                dashboard_addr: read(&mut env, &addr)?,
                dashboard_secret: read(&mut env, &dashboard_secret)?,
                route_mode: read(&mut env, &mode)?,
                profile_id,
                credential: read(&mut env, &capability)?,
                source_dns_requires_builtin: source_dns_requires_builtin != JNI_FALSE,
                transition,
                recovery: recovery != JNI_FALSE,
            };
            let dns = live_dns::Dns::decode(&read(&mut env, &dns)?, &read(&mut env, &nameserver_policy)?, profile_id)?;
            let host = host::Host::new(&env, &service)?;
            start(options, dns, host)
        })();
        match result {
            Ok(port) => i32::from(port),
            Err(error) => error_status(Err(error)),
        }
    }
}

core_jni! { fn nativeStopEngine(mut env: JNIEnv, _class: JClass, ticket: JString) -> jboolean {
    let Ok(ticket) = read(&mut env, &ticket) else { return JNI_FALSE; };
    let mut slot = RUN.lock();
    let Some(run) = slot.as_mut() else { return 1; };
    if (run.published || !ticket.is_empty()) && !run.matches(&ticket) { return JNI_FALSE; }
    if !run.stop() { return JNI_FALSE; }
    *slot = None;
    owner::clear();
    1
} }

core_jni! { fn nativeTunIpv6(_env: JNIEnv, _class: JClass) -> jboolean {
    jboolean::from(RUN.lock().as_ref().is_some_and(|run| run.published && run.ipv6))
} }

core_jni! { fn nativeIsRunning(_env: JNIEnv, _class: JClass) -> jboolean {
    jboolean::from(RUN.lock().as_ref().is_some_and(Run::ready))
} }

core_jni! { fn nativeVersion(env: JNIEnv, _class: JClass) -> jstring {
    let value = unsafe { CStr::from_ptr(meowz_native_version()) };
    string(&env, value.to_string_lossy())
} }

core_jni! { fn nativeGetLastError(env: JNIEnv, _class: JClass) -> jstring {
    string(&env, &*LAST_ERROR.lock())
} }

core_jni! { fn nativeGetUploadTraffic(_env: JNIEnv, _class: JClass) -> jlong {
    RUN.lock().as_mut().map_or(0, |run| run.traffic().0)
} }

core_jni! { fn nativeGetDownloadTraffic(_env: JNIEnv, _class: JClass) -> jlong {
    RUN.lock().as_mut().map_or(0, |run| run.traffic().1)
} }

core_jni! { fn nativeValidateProfileStructure(mut env: JNIEnv, _class: JClass, yaml: JString) -> jint {
    error_status((|| {
        let yaml = read(&mut env, &yaml)?;
        let stripped = profile::parse_on_stack(&yaml, |yaml| serde_yaml::to_string(&profile::prepare(yaml, &DnsUpstreams::Builtin, &Default::default())?.0).map_err(anyhow::Error::from))??;
        profile::validate(&stripped, "", MEOWZ_CONFIG_STRUCTURE_ONLY, None)
    })())
} }

core_jni! { fn nativeValidateConfig(mut env: JNIEnv, _class: JClass, yaml: JString, dns: JString, policy: JString) -> jint {
    error_status((|| {
        let yaml = read(&mut env, &yaml)?;
        let dns = live_dns::Dns::decode_unscoped(&read(&mut env, &dns)?, &read(&mut env, &policy)?)?;
        let prepared = profile::parse_on_stack(&yaml, |yaml| {
            anyhow::Ok(serde_yaml::to_string(&profile::prepare(yaml, &dns.mode, &dns.policy)?.0)?)
        })??;
        profile::validate(&prepared, &home()?, profile::dns_flags(&dns.mode, &dns.policy), None)
    })())
} }

core_jni! { fn nativeAdvanceDirectDnsForRun(mut env: JNIEnv, _class: JClass, ticket: JString, revision: jlong, _available: jboolean) -> jboolean {
    let Ok(ticket) = read(&mut env, &ticket) else { return JNI_FALSE; };
    let Ok(revision) = u64::try_from(revision) else { return JNI_FALSE; };
    let mut slot = RUN.lock();
    let Some(run) = slot.as_mut().filter(|run| run.ready() && run.matches(&ticket)) else { return JNI_FALSE; };
    if unsafe { meowz_engine_set_network_generation(run.engine, revision) } != OK { return JNI_FALSE; }
    run.dns_generation = revision;
    #[cfg(feature = "zerotier")]
    if let Some(node) = &run.overlay { node.advance_dns(revision); }
    1
} }

core_jni! { fn nativeResetOutboundForRun(mut env: JNIEnv, _class: JClass, ticket: JString, network: JString, local_cidrs: JString) {
    let (Ok(ticket), Ok(network), Ok(_local_cidrs)) =
        (read(&mut env, &ticket), read(&mut env, &network), read(&mut env, &local_cidrs)) else { return; };
    let mut slot = RUN.lock();
    let Some(run) = slot.as_mut().filter(|run| run.ready() && run.matches(&ticket)) else { return; };
    let generation = run.dns_generation;
    if unsafe { meowz_engine_network_changed(run.engine, generation) } == OK {
        run.network_generation = generation;
        #[cfg(feature = "zerotier")]
        if let Some(node) = &mut run.overlay { node.network_changed(generation, &_local_cidrs); }
        history::set_label(&network);
        history::apply_context(run);
    }
} }

core_jni! { fn nativeStartTun2Socks(
    mut env: JNIEnv, _class: JClass, _service: JObject, fd: jint, _dns_port: jint, root: JString,
    overlay: JString, block_udp_443: jboolean, ticket: JString, id: jlong,
) -> jint {
    let result = (|| -> Result<jint> {
        let ticket = read(&mut env, &ticket)?;
        let _root = read(&mut env, &root)?;
        let overlay = read(&mut env, &overlay)?;
        let config = serde_json::from_str::<serde_json::Value>(&overlay)?;
        let mut slot = RUN.lock();
        let run = slot.as_mut().filter(|run| run.ready() && run.matches(&ticket)).context("VPN run has changed")?;
        if !run.stop_attachment() { return Ok(-2); }
        let mut context = Box::new(AttachmentContext { host: run.host.clone(), id, notify: AtomicBool::new(false) });
        let hijack = config["dns_hijacking"].as_bool().unwrap_or(true);
        let mut flags = 0;
        if hijack { flags |= MEOWZ_ATTACHMENT_DNS_HIJACK; }
        if block_udp_443 != JNI_FALSE { flags |= MEOWZ_ATTACHMENT_BLOCK_UDP_443; }
        let spec = meowz_attachment_config {
            struct_size: size_of::<meowz_attachment_config>() as u32,
            flags, ipv4: input("172.19.0.1/30"),
            ipv6: input(if run.ipv6 { "fdfe:dcba:9876::1/126" } else { "" }),
            mtu: 1500, dns_stub_ipv4: [172, 19, 0, 2],
            context: (&mut *context as *mut AttachmentContext).cast(),
            on_exit: Some(attach_exit), on_packets_ready: None,
        };
        let mut handle = ptr::null_mut();
        #[cfg(feature = "zerotier")]
        overlay::prepare(run, &_root, config)?;
        let code = unsafe {
            #[cfg(feature = "zerotier")]
            if let Some(node) = &run.overlay { node.attach(run.engine, fd, &spec, &mut handle) }
            else { meowz_attachment_from_fd(run.engine, fd, &spec, &mut handle) }
            #[cfg(not(feature = "zerotier"))]
            meowz_attachment_from_fd(run.engine, fd, &spec, &mut handle)
        };
        status(code, "Attach VPN interface")?;
        run.attachment = Some(Attachment { handle, context });
        let code = unsafe { meowz_attachment_wait_ready(handle, READY_MS) };
        if code != OK {
            *LAST_ERROR.lock() = output(|buf, cap, needed| unsafe {
                meowz_attachment_error(handle, buf, cap, needed)
            }).ok().filter(|s| !s.is_empty()).unwrap_or_else(|| format!("TUN attach failed (MeowZ status {code})"));
            return Ok(if run.stop_attachment() { -1 } else { -2 });
        }
        let attached = run.attachment.as_ref().expect("installed attachment");
        attached.context.notify.store(true, Ordering::Release);
        if unsafe { meowz_attachment_wait_ready(handle, 0) } != OK {
            *LAST_ERROR.lock() = "TUN worker exited during startup".into();
            return Ok(if run.stop_attachment() { -1 } else { -2 });
        }
        Ok(0)
    })();
    result.unwrap_or_else(|error| error_status(Err(error)))
} }

core_jni! { fn nativeStopTun2Socks(mut env: JNIEnv, _class: JClass, ticket: JString, id: jlong) -> jboolean {
    let Ok(ticket) = read(&mut env, &ticket) else { return JNI_FALSE; };
    let mut slot = RUN.lock();
    let Some(run) = slot.as_mut().filter(|run| run.matches(&ticket)) else { return JNI_FALSE; };
    if run.attachment.as_ref().is_none_or(|attachment| attachment.context.id == id) {
        return jboolean::from(run.stop_attachment());
    }
    JNI_FALSE
} }

core_jni! { fn nativeOwnsTunAttachment(mut env: JNIEnv, _class: JClass, ticket: JString, id: jlong) -> jboolean {
    let Ok(ticket) = read(&mut env, &ticket) else { return JNI_FALSE; };
    jboolean::from(RUN.lock().as_ref().filter(|run| run.matches(&ticket))
        .and_then(|run| run.attachment.as_ref())
        .is_some_and(|attachment| attachment.context.id == id && attachment.context.notify.load(Ordering::Acquire)))
} }
