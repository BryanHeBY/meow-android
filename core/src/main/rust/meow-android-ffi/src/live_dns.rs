//! DNS changes are prepared in the core's config mutation lane and published
//! only after the staged preference is committed. The shared resolver slot
//! moves TUN, routing and DIRECT lookups together without restarting the VPN.

use crate::dns_override::{engine_dns_block, safe_endpoint, DnsIssue, DnsUpstreams};
use crate::engine;
use crate::nameserver_policy_override::NameserverPolicyOverride;
use anyhow::{anyhow, bail, Result};
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jlong, jstring};
use jni::JNIEnv;
use meow_api::routes::DnsServerHandle;
use meow_config::raw::{RawConfig, RawDns};
use meow_config::rule_provider::RuleProvider;
use meow_config::DnsConfig;
use meow_dns::Resolver;
use meow_tunnel::Tunnel;
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Weak};

struct Applied {
    mode: DnsUpstreams,
    resolver: Weak<Resolver>,
}

pub(crate) struct LiveDns {
    profile_id: i64,
    profile_dns: Option<serde_yaml::Value>,
    // Runtime overlays may synthesize a mapping for Built-in while the
    // original DNS block remains invalid in every profile-preserving mode.
    source_dns_requires_builtin: bool,
    nameserver_policy: NameserverPolicyOverride,
    geoip: Option<meow_config::PreparedFallbackGeoIp>,
    config_path: Option<String>,
    applied: Mutex<Applied>,
    raw_config: Arc<RwLock<RawConfig>>,
    rule_providers: Arc<RwLock<HashMap<String, Arc<RuleProvider>>>>,
    dns_server: Arc<RwLock<Option<DnsServerHandle>>>,
}

impl LiveDns {
    #[allow(
        clippy::too_many_arguments,
        reason = "each input comes from the starting engine generation"
    )]
    pub(crate) fn new(
        profile_id: i64,
        profile_dns: Option<serde_yaml::Value>,
        source_dns_requires_builtin: bool,
        nameserver_policy: NameserverPolicyOverride,
        geoip: Option<meow_config::PreparedFallbackGeoIp>,
        config_path: Option<String>,
        mode: DnsUpstreams,
        resolver: &Arc<Resolver>,
        raw_config: Arc<RwLock<RawConfig>>,
        rule_providers: Arc<RwLock<HashMap<String, Arc<RuleProvider>>>>,
        dns_server: Arc<RwLock<Option<DnsServerHandle>>>,
    ) -> Self {
        Self {
            profile_id,
            profile_dns,
            source_dns_requires_builtin,
            nameserver_policy,
            geoip,
            config_path,
            applied: Mutex::new(Applied {
                mode,
                resolver: Arc::downgrade(resolver),
            }),
            raw_config,
            rule_providers,
            dns_server,
        }
    }

    fn prepared_snapshot(
        &self,
    ) -> Option<(
        crate::fallback_geoip::ActivationKey,
        meow_config::PreparedFallbackGeoIp,
    )> {
        let reader = self.geoip.clone()?;
        Some((
            crate::fallback_geoip::ActivationKey {
                profile: self.profile_id,
                mode: self.applied.lock().mode.clone(),
                policy: self.nameserver_policy.clone(),
            },
            reader,
        ))
    }

    fn candidate(&self, tunnel: &Tunnel, mode: &DnsUpstreams) -> Result<Option<RawConfig>> {
        if self.source_dns_requires_builtin && !matches!(mode, DnsUpstreams::Builtin) {
            bail!(DnsIssue::ResolverRejected);
        }
        let applied = self.applied.lock();
        if applied.mode == *mode && applied.resolver.ptr_eq(&Arc::downgrade(&tunnel.resolver())) {
            return Ok(None);
        }
        drop(applied);
        let block = engine_dns_block(self.profile_dns.clone(), mode, &self.nameserver_policy)
            .map_err(|_| DnsIssue::ResolverRejected)?;
        let mut dns: RawDns = serde_yaml::from_value(serde_yaml::Value::Mapping(block))
            .map_err(|_| DnsIssue::ResolverRejected)?;
        let mut candidate = self.raw_config.read().clone();
        // Keep the store opened at startup so the same fake IP remains
        // attached to the same name after a mode change.
        if let Some(previous) = &candidate.dns {
            dns.store_fake_ip = previous.store_fake_ip;
            if dns.fake_ip_range6.is_none() {
                dns.fake_ip_range6.clone_from(&previous.fake_ip_range6);
            }
        }
        candidate.dns = Some(dns);
        Ok(Some(candidate))
    }

    async fn rebuild(&self, tunnel: &Tunnel, candidate: &RawConfig) -> Result<Option<DnsConfig>> {
        let route = tunnel.route_snapshot();
        let rule_providers = self.rule_providers.read().clone();
        meow_api::routes::reconcile_dns_config_with_fallback_geoip(
            &self.raw_config,
            candidate,
            self.config_path.as_deref(),
            &route.proxies,
            Some(&rule_providers),
            None,
            Some(tunnel.resolver()),
            Some(&route.dialer_registry),
            self.geoip.as_ref(),
        )
        .await
        .map_err(|_| anyhow!(DnsIssue::ResolverRejected))
    }

    fn publish(
        &self,
        tunnel: &Tunnel,
        dns: Option<&DnsConfig>,
        candidate: RawConfig,
        mode: DnsUpstreams,
    ) {
        if let Some(dns) = dns {
            dns.resolver
                .restore_reverse_cache(tunnel.resolver().reverse_cache_snapshot());
            meow_api::routes::install_resolver_everywhere(tunnel, &self.dns_server, dns);
        }
        self.raw_config.write().dns = candidate.dns;
        *self.applied.lock() = Applied {
            mode,
            resolver: Arc::downgrade(&tunnel.resolver()),
        };
    }
}

fn commit(
    mode: DnsUpstreams,
    running_profile_id: Option<i64>,
    persist: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let Some(running_profile_id) = running_profile_id else {
        return persist();
    };
    crate::get_runtime().block_on(async {
        let _lane = meow_api::routes::CONFIG_MUTATION.lock().await;
        let running = crate::ENGINE
            .lock()
            .as_ref()
            .map(|state| (state.tunnel.clone(), Arc::clone(&state.live_dns)));
        let (tunnel, live) = running.ok_or(DnsIssue::ProfileChanged)?;
        if live.profile_id != running_profile_id {
            bail!(DnsIssue::ProfileChanged);
        }
        let route = tunnel.route_snapshot();
        mode.check_targets(|name| route.proxies.get(name).map(Arc::as_ref))?;
        let prepared = match live.candidate(&tunnel, &mode)? {
            Some(candidate) => Some((live.rebuild(&tunnel, &candidate).await?, candidate)),
            None => None,
        };
        if let Some((Some(dns), _)) = &prepared {
            mode.check_resolver(&dns.resolver)?;
        } else {
            mode.check_resolver(&tunnel.resolver())?;
        }
        let engine = crate::ENGINE.lock();
        if !engine
            .as_ref()
            .is_some_and(|state| Arc::ptr_eq(&state.live_dns, &live))
        {
            bail!(DnsIssue::ProfileChanged);
        }
        // Renaming is the only fallible operation after preparation. Until
        // it succeeds, every consumer keeps the existing resolver.
        persist()?;
        if let Some((dns, candidate)) = prepared {
            live.publish(&tunnel, dns.as_ref(), candidate, mode);
        }
        Ok(())
    })
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    mode: Option<&'static str>,
    missing_main: bool,
    primary: Vec<String>,
    fallback: Vec<String>,
    direct: Vec<String>,
    node: Vec<String>,
    bootstrap: Vec<String>,
    policy_entries: usize,
    running_profile_id: Option<i64>,
}

fn status() -> Status {
    let _lane = meow_api::routes::CONFIG_MUTATION.blocking_lock();
    let engine = crate::ENGINE.lock();
    let Some(state) = engine.as_ref() else {
        return Status::default();
    };
    let live = &state.live_dns;
    let applied = live.applied.lock();
    let own = applied
        .resolver
        .ptr_eq(&Arc::downgrade(&state.tunnel.resolver()));
    let raw = live.raw_config.read();
    let dns = raw.dns.as_ref();
    let endpoints = |list: Option<&Vec<String>>| {
        list.into_iter()
            .flatten()
            .take(12)
            .map(|entry| safe_endpoint(entry))
            .collect()
    };
    Status {
        mode: Some(if own { applied.mode.mode() } else { "external" }),
        missing_main: own
            && engine::uses_missing_dns_pool(live.profile_dns.as_ref(), &applied.mode),
        primary: endpoints(dns.and_then(|d| d.nameserver.as_ref())),
        fallback: endpoints(dns.and_then(|d| d.fallback.as_ref())),
        direct: endpoints(dns.and_then(|d| d.direct_nameserver.as_ref())),
        node: endpoints(dns.and_then(|d| d.proxy_server_nameserver.as_ref())),
        bootstrap: endpoints(dns.and_then(|d| d.default_nameserver.as_ref())),
        policy_entries: dns
            .and_then(|d| d.nameserver_policy.as_ref())
            .map_or(0, |policy| policy.len()),
        running_profile_id: Some(live.profile_id).filter(|&id| id > 0),
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeDnsStatus(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let json = serde_json::to_string(&status()).expect("DNS status is serializable");
    env.new_string(json)
        .map_or(std::ptr::null_mut(), |s| s.into_raw())
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeCommitDns(
    mut env: JNIEnv,
    _class: JClass,
    settings: JString,
    staged: JString,
    target: JString,
    selected_profile_id: jlong,
    apply_live: jboolean,
) -> jstring {
    let mut read = |value: &JString| {
        env.get_string(value)
            .map(String::from)
            .map_err(|_| DnsIssue::InvalidSettings)
    };
    let result = (|| {
        let (mode, owner) = DnsUpstreams::decode_scoped(&read(&settings)?)
            .map_err(|_| DnsIssue::InvalidSettings)?;
        mode.check_android_support()?;
        mode.require_scope(owner, selected_profile_id)?;
        let staged = read(&staged)?;
        let target = read(&target)?;
        commit(
            mode,
            (apply_live != 0).then_some(selected_profile_id),
            || std::fs::rename(staged, target).map_err(|_| anyhow!(DnsIssue::SaveFailed)),
        )
    })();
    dns_result(&env, result)
}

fn dns_result(env: &JNIEnv, result: Result<()>) -> jstring {
    result
        .err()
        .map(|e| {
            e.downcast::<DnsIssue>()
                .unwrap_or(DnsIssue::ResolverRejected)
        })
        .and_then(|issue| env.new_string(issue.to_string()).ok())
        .map_or(std::ptr::null_mut(), |s| s.into_raw())
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeCheckCachedDnsForProfile(
    mut env: JNIEnv,
    _class: JClass,
    yaml: JString,
    settings: JString,
    nameserver_policy: JString,
    frozen_profile: jlong,
    transition: jlong,
    recovery: jboolean,
) -> jstring {
    let result = (|| {
        let yaml: String = env
            .get_string(&yaml)
            .map_err(|_| DnsIssue::InvalidSettings)?
            .into();
        let settings: String = env
            .get_string(&settings)
            .map_err(|_| DnsIssue::InvalidSettings)?
            .into();
        let (mode, _) =
            DnsUpstreams::decode_scoped(&settings).map_err(|_| DnsIssue::InvalidSettings)?;
        let policy_wire: String = env
            .get_string(&nameserver_policy)
            .map_err(|_| DnsIssue::InvalidSettings)?
            .into();
        let policy = NameserverPolicyOverride::decode(&policy_wire)
            .map_err(|_| DnsIssue::InvalidSettings)?;
        mode.check_android_support()?;
        mode.check_cached_profile(&yaml, &policy)?;
        if policy.uses_prepared_geoip() {
            if transition > 0 {
                let key = crate::fallback_geoip::ActivationKey {
                    profile: frozen_profile,
                    mode,
                    policy,
                };
                crate::fallback_geoip::transition_reader(
                    transition,
                    &key,
                    recovery != jni::sys::JNI_FALSE,
                    false,
                )?;
            } else if frozen_profile > 0 {
                let running = crate::ENGINE.lock();
                if !running.as_ref().is_some_and(|engine| {
                    let live = &engine.live_dns;
                    live.profile_id == frozen_profile
                        && live.nameserver_policy == policy
                        && live.geoip.is_some()
                }) {
                    bail!(DnsIssue::ProfileChanged);
                }
            } else {
                crate::get_runtime().block_on(crate::fallback_geoip::prepare())?;
            }
        }
        Ok(())
    })();
    dns_result(&env, result)
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeBeginFallbackGeoIpTransition(
    _env: JNIEnv,
    _class: JClass,
) -> jlong {
    crate::fallback_geoip::begin()
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeStageFallbackGeoIpTransition(
    mut env: JNIEnv,
    _class: JClass,
    token: jlong,
    previous_profile: jlong,
    previous_needs_reader: jboolean,
    candidate_profile: jlong,
    settings: JString,
    policy: JString,
) -> jlong {
    let stage = || -> Result<i64> {
        let wire: String = env.get_string(&settings)?.into();
        let policy: String = env.get_string(&policy)?.into();
        let (mode, _) = DnsUpstreams::decode_scoped(&wire)?;
        let policy = NameserverPolicyOverride::decode(&policy)?;
        let previous = {
            let engine = crate::ENGINE.lock();
            let live = &engine.as_ref().ok_or(DnsIssue::ProfileChanged)?.live_dns;
            if live.profile_id != previous_profile {
                bail!(DnsIssue::ProfileChanged);
            }
            live.prepared_snapshot()
        };
        if previous_needs_reader != jni::sys::JNI_FALSE && previous.is_none() {
            bail!(DnsIssue::ProfileChanged);
        }
        let candidate = if policy.uses_prepared_geoip() {
            let key = crate::fallback_geoip::ActivationKey {
                profile: candidate_profile,
                mode,
                policy,
            };
            let reader = crate::get_runtime().block_on(crate::fallback_geoip::prepare())?;
            Some((key, reader))
        } else {
            None
        };
        let holds_reader = candidate.is_some() || previous.is_some();
        crate::fallback_geoip::stage(token, candidate, previous)?;
        Ok(if holds_reader { token } else { 0 })
    };
    let mut stage = stage;
    stage().unwrap_or_else(|error| {
        if error.downcast_ref::<DnsIssue>() == Some(&DnsIssue::GeoIpUnavailable) {
            -1
        } else {
            -2
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeDiscardFallbackGeoIpTransition(
    _env: JNIEnv,
    _class: JClass,
    transition: jlong,
) {
    crate::fallback_geoip::discard(transition);
}

#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeCheckFallbackGeoIp(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    if crate::get_runtime()
        .block_on(crate::fallback_geoip::prepare())
        .is_ok()
    {
        jni::sys::JNI_TRUE
    } else {
        jni::sys::JNI_FALSE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{dns_query, from_the_profile_nameserver, SERIAL};
    use std::net::IpAddr;
    use std::time::Duration;

    fn apply(mode: DnsUpstreams) -> Result<()> {
        let running_id = status().running_profile_id;
        commit(mode, running_id, || Ok(()))
    }

    fn resolver() -> Arc<meow_dns::Resolver> {
        Arc::clone(
            &crate::DNS_RESOLVER
                .read()
                .as_ref()
                .expect("a resolver")
                .read()
                .resolver,
        )
    }

    fn nameservers() -> Option<Vec<String>> {
        let engine = crate::ENGINE.lock();
        let raw = engine.as_ref().unwrap().live_dns.raw_config.read();
        raw.dns.as_ref().and_then(|d| d.nameserver.clone())
    }

    fn txt_response_code(resolver: &meow_dns::Resolver) -> u8 {
        let query = dns_query("meow-test.invalid", 16);
        let reply = crate::get_runtime()
            .block_on(meow_dns::DnsServer::handle_query(&query, resolver))
            .unwrap();
        reply[3] & 0x0f
    }

    /// Starts an engine on `profile`, run from a fresh home dir that the
    /// returned guard removes along with the engine.
    fn start(profile: &str, upstreams: DnsUpstreams, name: &str) -> impl Drop {
        start_engine(Some(profile), upstreams, name)
    }

    fn start_engine(profile: Option<&str>, upstreams: DnsUpstreams, name: &str) -> impl Drop {
        start_with_source_shape(profile, upstreams, name, false)
    }

    fn start_with_source_shape(
        profile: Option<&str>,
        upstreams: DnsUpstreams,
        name: &str,
        source_requires_builtin: bool,
    ) -> impl Drop {
        start_with_policy(
            profile,
            upstreams,
            name,
            source_requires_builtin,
            Default::default(),
        )
    }

    fn start_with_policy(
        profile: Option<&str>,
        upstreams: DnsUpstreams,
        name: &str,
        source_requires_builtin: bool,
        policy: NameserverPolicyOverride,
    ) -> impl Drop {
        start_with_policy_and_home(
            profile,
            upstreams,
            name,
            source_requires_builtin,
            policy,
            |_| {},
        )
    }

    fn start_with_policy_and_home(
        profile: Option<&str>,
        upstreams: DnsUpstreams,
        name: &str,
        source_requires_builtin: bool,
        policy: NameserverPolicyOverride,
        prepare_home: impl FnOnce(&std::path::Path),
    ) -> impl Drop {
        struct Running(std::path::PathBuf);
        impl Drop for Running {
            fn drop(&mut self) {
                crate::stop_engine();
                *crate::HOME_DIR.lock() = None;
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        // `<dir>/meow`, as the app's `no_backup/meow`: the engine takes the
        // parent for `XDG_CONFIG_HOME`, and keeps its logbook under the home.
        let dir = std::env::temp_dir().join(format!("meow-{name}-{}", std::process::id()));
        let home = dir.join("meow");
        std::fs::create_dir_all(&home).unwrap();
        if let Some(profile) = profile {
            std::fs::write(home.join("config.yaml"), profile).unwrap();
        }
        prepare_home(&home);
        *crate::HOME_DIR.lock() = Some(home.to_str().unwrap().to_string());
        let running = Running(dir);
        assert_eq!(
            crate::start_engine_with_policy(
                None,
                None,
                upstreams,
                41,
                source_requires_builtin,
                policy
            ),
            0,
            "{}",
            crate::get_error()
        );
        running
    }

    /// Off and on again on a running engine: the queries move to the other
    /// upstreams, everything the tunnel and tun2socks resolve through moves
    /// with them, and the addresses answered before the switch still name
    /// their hosts: a real one, and a fake one also for a profile that
    /// persists its fake IPs, whose `store-fake-ip` the built-in block drops.
    #[test]
    fn the_switch_moves_a_running_engine_and_keeps_the_addresses_it_answered() {
        let _serial = SERIAL.lock();
        let rt = crate::get_runtime();
        let engine = start(
            "dns:\n  store-fake-ip: true\n  nameserver: ['rcode://refused']\n\
             rules: [MATCH,DIRECT]\n",
            DnsUpstreams::Profile,
            "live-dns",
        );

        let before = resolver();
        assert_eq!(txt_response_code(&before), 5);
        let fake = rt
            .block_on(before.lookup_ipv4("a.example"))
            .expect("a fake IP");
        assert!(before.is_fake_ip(fake));
        let real = IpAddr::from([203, 0, 113, 7]);
        before.preload_cache("real.example", &[real], Duration::from_secs(60));

        apply(DnsUpstreams::Builtin).unwrap();
        let builtin = resolver();
        assert!(
            !Arc::ptr_eq(&builtin, &before),
            "the resolver was not rebuilt"
        );
        assert!(Arc::ptr_eq(&builtin, &engine::tunnel().unwrap().resolver()));
        assert_eq!(builtin.reverse_lookup(fake).as_deref(), Some("a.example"));
        assert_eq!(
            builtin.reverse_lookup(real).as_deref(),
            Some("real.example")
        );
        let builtin_pool = crate::dns_override::CN_NAMESERVERS
            .iter()
            .map(|ns| ns.to_string());
        assert_eq!(nameservers(), Some(builtin_pool.collect()));

        apply(DnsUpstreams::Profile).unwrap();
        let profile = resolver();
        assert!(!Arc::ptr_eq(&profile, &builtin));
        assert_eq!(txt_response_code(&profile), 5);
        assert_eq!(profile.reverse_lookup(fake).as_deref(), Some("a.example"));
        assert_eq!(
            profile.reverse_lookup(real).as_deref(),
            Some("real.example")
        );
        assert_eq!(
            rt.block_on(profile.lookup_ipv4("a.example")),
            Some(fake),
            "the host got another fake IP"
        );
        assert_eq!(nameservers(), Some(vec!["rcode://refused".into()]));

        // Already there: nothing is rebuilt.
        apply(DnsUpstreams::Profile).unwrap();
        assert!(Arc::ptr_eq(&resolver(), &profile));

        drop(engine);
        assert!(crate::DNS_RESOLVER.read().is_none());
        // With no engine there is nothing to switch.
        apply(DnsUpstreams::Builtin).unwrap();
    }

    /// A profile DNS block that does not build leaves the engine where it
    /// was, and still counts as not switched: turning the switch back on is
    /// a no-op, not a second rebuild.
    #[test]
    fn a_profile_dns_that_fails_keeps_the_running_one() {
        let _serial = SERIAL.lock();
        let _engine = start(
            "dns:\n  nameserver-policy:\n    'rule-set:missing': udp://127.0.0.1:1\n\
             rules: [MATCH,DIRECT]\n",
            DnsUpstreams::Builtin,
            "live-dns-broken",
        );
        let before = resolver();

        let err = commit(DnsUpstreams::Profile, Some(41), || {
            panic!("rejected resolver reached persistence")
        })
        .unwrap_err();
        assert_eq!(
            err.downcast::<DnsIssue>().unwrap(),
            DnsIssue::ResolverRejected
        );
        assert!(Arc::ptr_eq(&resolver(), &before));
        assert!(Arc::ptr_eq(&engine::tunnel().unwrap().resolver(), &before));

        apply(DnsUpstreams::Builtin).unwrap();
        assert!(Arc::ptr_eq(&resolver(), &before));
    }

    #[test]
    fn dns_ipv6_wire_override_survives_builtin_start_and_live_profile_switch() {
        let _serial = SERIAL.lock();
        let rt = crate::get_runtime();
        let profile = "ipv6: false\nhosts: { 'wire.test': '2001:db8::53' }\ndns:\n  ipv6: true\n  use-hosts: true\n  nameserver: ['rcode://refused']\nrules: ['MATCH,DIRECT']\n";
        let explicit_off = NameserverPolicyOverride::decode(r#"{"ipv6":false}"#).unwrap();
        let ask = |dns: &meow_dns::Resolver, answers| {
            let query = dns_query("wire.test", 28);
            let reply = rt
                .block_on(meow_dns::DnsServer::handle_query(&query, dns))
                .unwrap();
            assert_eq!(reply[3] & 0xf, 0);
            assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), answers);
        };

        // Real Built-in startup overlay, with all unrelated upstreams replaced
        // by local synthetic REFUSED before any query can leave this fixture.
        let builtin_fixture = rt
            .block_on(engine::load_profile_with_policy(
                profile,
                &DnsUpstreams::Builtin,
                &explicit_off,
                |stripped| async move {
                    let mut raw = meow_config::parse_raw_yaml(&stripped)?;
                    let dns = raw.dns.as_mut().unwrap();
                    dns.nameserver = Some(vec!["rcode://refused".into()]);
                    dns.default_nameserver = dns.nameserver.clone();
                    dns.proxy_server_nameserver = dns.nameserver.clone();
                    engine::build_startup_config(raw, None).await
                },
            ))
            .unwrap();
        ask(&builtin_fixture.config.dns.resolver, 0);

        let running = start_with_policy(
            Some(profile),
            DnsUpstreams::Builtin,
            "dns-ipv6-live",
            false,
            explicit_off,
        );
        apply(DnsUpstreams::Profile).unwrap();
        ask(&resolver(), 0);
        drop(running);

        let _cold = start_with_policy(
            Some(profile),
            DnsUpstreams::Profile,
            "dns-ipv6-cold",
            false,
            NameserverPolicyOverride::default(),
        );
        ask(&resolver(), 1);
    }

    #[test]
    fn dns_ipv6_custom_mode_uses_authored_or_explicit_policy_with_outbound_ipv6_disabled() {
        let _serial = SERIAL.lock();
        let rt = crate::get_runtime();
        let custom = DnsUpstreams::decode(
            r#"{"version":1,"mode":"custom","profileId":41,"upstreams":[{"transport":"tcp","endpoint":"127.0.0.1:1","egress":"proxy","proxy":"Node"}]}"#,
        ).unwrap();
        for (authored, wire, expected) in [
            (true, "null", true),
            (true, r#"{"ipv6":false}"#, false),
            (false, r#"{"ipv6":true}"#, true),
        ] {
            let profile = format!(
                "ipv6: false\nproxies: [{{name: Node, type: http, server: 127.0.0.1, port: 1}}]\ndns:\n  ipv6: {authored}\n  fake-ip-range6: 'fdfe:dcba:9877::/64'\n  nameserver: ['rcode://refused']\nrules: ['MATCH,DIRECT']\n"
            );
            let snapshot = NameserverPolicyOverride::decode(wire).unwrap();
            custom.check_cached_profile(&profile, &snapshot).unwrap();
            let loaded = rt
                .block_on(engine::load_profile_with_policy(
                    &profile,
                    &custom,
                    &snapshot,
                    |stripped| async move {
                        let raw = meow_config::parse_raw_yaml(&stripped)?;
                        assert!(!meow_config::effective_ipv6(raw.ipv6));
                        engine::build_startup_config(raw, None).await
                    },
                ))
                .unwrap();
            let resolver = &loaded.config.dns.resolver;
            for (qtype, present) in [(1, true), (28, expected)] {
                let query = dns_query("wire.test", qtype);
                let reply = rt
                    .block_on(meow_dns::DnsServer::handle_query(&query, resolver))
                    .unwrap();
                assert_eq!(reply[3] & 0xf, 0, "{authored}: {wire}");
                assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), u16::from(present));
                if present && qtype == 28 {
                    let tail: [u8; 16] = reply[reply.len() - 16..].try_into().unwrap();
                    assert_eq!(
                        resolver
                            .reverse_lookup(std::net::Ipv6Addr::from(tail).into())
                            .as_deref(),
                        Some("wire.test")
                    );
                }
            }
        }
    }

    #[test]
    fn bootstrap_override_resolves_actual_local_upstream_and_stays_frozen_live() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        fn answer(query: &[u8], ip: [u8; 4]) -> Vec<u8> {
            let mut end = 12;
            while query[end] != 0 {
                end += 1 + usize::from(query[end]);
            }
            end += 5;
            let found = query[end - 4..end - 2] == [0, 1];
            let mut reply = query[..end].to_vec();
            reply[2..4].copy_from_slice(&[0x81, 0x80]);
            reply[6..12].copy_from_slice(&[0, u8::from(found), 0, 0, 0, 0]);
            if found {
                reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                reply.extend_from_slice(&ip);
            }
            reply
        }

        let _serial = SERIAL.lock();
        let rt = crate::get_runtime();
        let (authored, chosen, upstream) = rt.block_on(async {
            (
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
                tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
                tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            )
        });
        let authored_addr = authored.local_addr().unwrap();
        let chosen_addr = chosen.local_addr().unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let authored_hits = Arc::new(AtomicUsize::new(0));
        let chosen_hits = Arc::new(AtomicUsize::new(0));
        let a_hits = authored_hits.clone();
        let c_hits = chosen_hits.clone();
        let authored_task = rt.spawn(async move {
            loop {
                let (mut conn, _) = authored.accept().await.unwrap();
                let len = usize::from(conn.read_u16().await.unwrap());
                let mut query = vec![0; len];
                conn.read_exact(&mut query).await.unwrap();
                assert_eq!(&query[13..25], b"fixture-root");
                a_hits.fetch_add(1, Ordering::Relaxed);
                let reply = answer(&query, [127, 0, 0, 1]);
                conn.write_u16(reply.len() as u16).await.unwrap();
                conn.write_all(&reply).await.unwrap();
            }
        });
        let chosen_task = rt.spawn(async move {
            let mut buf = [0; 1536];
            loop {
                let (len, peer) = chosen.recv_from(&mut buf).await.unwrap();
                assert!([b"fixture-root", b"fixture-live"]
                    .iter()
                    .any(|name| &buf[13..25] == name.as_slice()));
                c_hits.fetch_add(1, Ordering::Relaxed);
                chosen
                    .send_to(&answer(&buf[..len], [127, 0, 0, 1]), peer)
                    .await
                    .unwrap();
            }
        });
        let upstream_task = rt.spawn(async move {
            let mut buf = [0; 1536];
            loop {
                let (len, peer) = upstream.recv_from(&mut buf).await.unwrap();
                upstream
                    .send_to(&answer(&buf[..len], [192, 0, 2, 84]), peer)
                    .await
                    .unwrap();
            }
        });

        let profile = format!("ipv6: false\ndns:\n  nameserver: ['udp://fixture-root.invalid:{upstream_port}']\n  default-nameserver: ['tcp://{authored_addr}']\n  fake-ip-filter: ['+.test']\nrules: ['MATCH,DIRECT']\n");
        let snapshot = NameserverPolicyOverride::decode(
            &serde_json::json!({
                "bootstrap":[{"transport":"UDP", "endpoint":chosen_addr.to_string()}]
            })
            .to_string(),
        )
        .unwrap();
        let ask = |name| {
            let query = dns_query(name, 1);
            let reply = rt
                .block_on(meow_dns::DnsServer::handle_query(&query, &resolver()))
                .unwrap();
            assert_eq!(&reply[6..8], &[0, 1]);
            assert_eq!(&reply[reply.len() - 4..], &[192, 0, 2, 84]);
        };
        let running = start_with_policy(
            Some(&profile),
            DnsUpstreams::Profile,
            "bootstrap-chosen",
            false,
            snapshot,
        );
        let boot_hits = chosen_hits.load(Ordering::Relaxed);
        assert!(boot_hits > 0);
        assert_eq!(authored_hits.load(Ordering::Relaxed), 0);
        ask("startup.test");
        let custom = DnsUpstreams::decode(&serde_json::json!({
            "version":1, "mode":"custom",
            "upstreams":[{"transport":"udp","endpoint":format!("fixture-live.invalid:{upstream_port}"),"egress":"direct"}],
        }).to_string()).unwrap();
        apply(custom).unwrap();
        ask("live.test");
        assert!(chosen_hits.load(Ordering::Relaxed) > boot_hits);
        assert_eq!(authored_hits.load(Ordering::Relaxed), 0);
        drop(running);

        let _cold = start_with_policy(
            Some(&profile),
            DnsUpstreams::Profile,
            "bootstrap-inherited",
            false,
            NameserverPolicyOverride::default(),
        );
        ask("cold.test");
        assert!(authored_hits.load(Ordering::Relaxed) > 0);
        authored_task.abort();
        chosen_task.abort();
        upstream_task.abort();
    }

    #[test]
    fn geoip_reader_from_app_home_is_frozen_across_live_dns_changes() {
        async fn serve(socket: tokio::net::UdpSocket, is_backup: bool) {
            let mut buf = [0; 1536];
            loop {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let mut end = 12;
                while buf[end] != 0 {
                    end += 1 + usize::from(buf[end]);
                }
                end += 5;
                let mut reply = buf[..end.min(n)].to_vec();
                reply[2..4].copy_from_slice(&[0x81, 0x80]);
                reply[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
                reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                let address = if is_backup {
                    [203, 0, 113, 177]
                } else if buf[13..end].starts_with(b"foreign") {
                    [198, 51, 100, 23]
                } else {
                    [192, 0, 2, 19]
                };
                reply.extend_from_slice(&address);
                socket.send_to(&reply, peer).await.unwrap();
            }
        }
        let _serial = SERIAL.lock();
        let rt = crate::get_runtime();
        let (primary, backup) = rt.block_on(async {
            (
                tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
                tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            )
        });
        let main_addr = primary.local_addr().unwrap();
        let backup_addr = backup.local_addr().unwrap();
        let prim_task = rt.spawn(serve(primary, false));
        let backup_task = rt.spawn(serve(backup, true));
        let profile = format!("dns:\n  nameserver: ['udp://{main_addr}']\n  default-nameserver: ['udp://{main_addr}']\n  fake-ip-filter: ['+.test']\nrules: ['MATCH,DIRECT']\n");
        let policy = NameserverPolicyOverride::decode(&serde_json::json!({
            "fallback": {"mode":"replace", "endpoints":[{"transport":"UDP","endpoint":backup_addr.to_string()}],
                         "domains":[],"cidrs":[],"geoIpCountry":"DE"}
        }).to_string()).unwrap();
        let engine = start_with_policy_and_home(
            Some(&profile),
            DnsUpstreams::Profile,
            "geoip-frozen",
            false,
            policy,
            |home| {
                std::fs::write(
                    home.join("Country.mmdb"),
                    crate::fallback_geoip::test_fixture(true),
                )
                .unwrap();
            },
        );
        let ask = |host, expected: [u8; 4]| {
            let query = dns_query(host, 1);
            let reply = rt
                .block_on(meow_dns::DnsServer::handle_query(&query, &resolver()))
                .unwrap();
            assert_eq!(&reply[6..8], &[0, 1], "{host}");
            assert_eq!(&reply[reply.len() - 4..], expected.as_slice(), "{host}");
        };
        ask("domestic.test", [192, 0, 2, 19]);
        ask("foreign.test", [203, 0, 113, 177]);
        let live_home = crate::HOME_DIR.lock().clone().unwrap();
        std::fs::remove_file(std::path::Path::new(&live_home).join("Country.mmdb")).unwrap();
        let custom = DnsUpstreams::decode(&serde_json::json!({
            "version":1,"mode":"custom","upstreams":[{"transport":"udp","endpoint":main_addr.to_string(),"egress":"direct"}]
        }).to_string()).unwrap();
        apply(custom).unwrap();
        ask("foreign-again.test", [203, 0, 113, 177]);
        drop(engine);
        prim_task.abort();
        backup_task.abort();
    }

    #[test]
    fn fallback_override_queries_real_domain_and_cidr_gates_and_stays_frozen_live() {
        async fn serve(socket: tokio::net::UdpSocket, fallback: bool) {
            let mut buf = [0; 1536];
            loop {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let mut end = 12;
                while buf[end] != 0 {
                    end += 1 + usize::from(buf[end]);
                }
                end += 5;
                let mut reply = buf[..end.min(n)].to_vec();
                reply[2..4].copy_from_slice(&[0x81, 0x80]);
                reply[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
                reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                reply.extend_from_slice(if fallback {
                    &[198, 51, 100, 9]
                } else if buf[13..end].starts_with(b"reject") {
                    &[203, 0, 113, 5]
                } else {
                    &[192, 0, 2, 53]
                });
                socket.send_to(&reply, peer).await.unwrap();
            }
        }
        let _serial = SERIAL.lock();
        let rt = crate::get_runtime();
        let (main, fallback) = rt.block_on(async {
            (
                tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
                tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            )
        });
        let primary = main.local_addr().unwrap();
        let backup = fallback.local_addr().unwrap();
        let _main_task = rt.spawn(serve(main, false));
        let _fallback_task = rt.spawn(serve(fallback, true));
        let replacement = NameserverPolicyOverride::decode(
            &serde_json::json!({
                "fallback": {"mode": "replace",
                    "endpoints": [{"transport":"UDP", "endpoint":backup.to_string()}],
                    "domains":["+.domain.test"], "cidrs":["203.0.113.0/24"]}
            })
            .to_string(),
        )
        .unwrap();
        let disabled =
            NameserverPolicyOverride::decode(r#"{"fallback":{"mode":"disabled"}}"#).unwrap();
        let profile = format!("dns:\n  nameserver: ['udp://{primary}']\n  default-nameserver: ['udp://{primary}']\n  fake-ip-filter: ['+.test']\nrules: ['MATCH,DIRECT']\n");
        let ask = |dns: &meow_dns::Resolver, name, ip: [u8; 4]| {
            let query = dns_query(name, 1);
            let reply = rt
                .block_on(meow_dns::DnsServer::handle_query(&query, dns))
                .unwrap();
            assert_eq!(&reply[6..8], &[0, 1], "{name}");
            assert_eq!(&reply[reply.len() - 4..], ip.as_slice(), "{name}");
        };
        let running = start_with_policy(
            Some(&profile),
            DnsUpstreams::Profile,
            "fallback-replace",
            false,
            replacement,
        );
        ask(&resolver(), "sub.domain.test", [198, 51, 100, 9]);
        ask(&resolver(), "reject.test", [198, 51, 100, 9]);
        ask(&resolver(), "ordinary.test", [192, 0, 2, 53]);
        let custom = DnsUpstreams::decode(&serde_json::json!({
            "version":1, "mode":"custom",
            "upstreams":[{"transport":"udp", "endpoint":primary.to_string(), "egress":"direct"}],
        }).to_string()).unwrap();
        apply(custom).unwrap();
        ask(&resolver(), "fresh.domain.test", [198, 51, 100, 9]);
        drop(running);
        let _cold = start_with_policy(
            Some(&profile),
            DnsUpstreams::Profile,
            "fallback-disabled",
            false,
            disabled,
        );
        ask(&resolver(), "sub.domain.test", [192, 0, 2, 53]);
        ask(&resolver(), "reject.test", [203, 0, 113, 5]);
        _main_task.abort();
        _fallback_task.abort();
    }

    #[test]
    fn ordered_nameserver_policy_snapshot_routes_real_dns_and_survives_live_changes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        fn txt_response(query: &[u8], mark: u8) -> Vec<u8> {
            let mut end = 12;
            while query[end] != 0 {
                end += 1 + usize::from(query[end]);
            }
            end += 5;
            let mut reply = query[..end].to_vec();
            reply[2..4].copy_from_slice(&[0x81, 0x80]);
            reply[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
            reply.extend_from_slice(&[0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60, 0, 2, 1, mark]);
            reply
        }

        let _serial = SERIAL.lock();
        let rt = crate::get_runtime();
        let (udp, tcp) = rt.block_on(async {
            (
                tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
            )
        });
        let udp_row = serde_json::json!({
            "pattern": "example.test", "transport": "UDP", "endpoint": udp.local_addr().unwrap().to_string()
        });
        let tcp_row = serde_json::json!({
            "pattern": "+.example.test", "transport": "TCP", "endpoint": tcp.local_addr().unwrap().to_string()
        });
        let uni = rt.spawn(async move {
            let mut buf = [0u8; 1536];
            loop {
                let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
                udp.send_to(&txt_response(&buf[..n], b'U'), peer)
                    .await
                    .unwrap();
            }
        });
        let tni = rt.spawn(async move {
            loop {
                let (mut stream, _) = tcp.accept().await.unwrap();
                tokio::spawn(async move {
                    // Respond on an existing pooled TCP socket, not just at connect.
                    while let Ok(n) = stream.read_u16().await {
                        let mut query = vec![0u8; usize::from(n)];
                        if stream.read_exact(&mut query).await.is_err() {
                            break;
                        }
                        let reply = txt_response(&query, b'T');
                        if stream.write_u16(reply.len() as u16).await.is_err()
                            || stream.write_all(&reply).await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        let first = NameserverPolicyOverride::decode(
            &serde_json::json!([udp_row.clone(), tcp_row.clone()]).to_string(),
        )
        .unwrap();
        let reversed =
            NameserverPolicyOverride::decode(&serde_json::json!([tcp_row, udp_row]).to_string())
                .unwrap();
        let profile = "dns:\n  nameserver: ['rcode://refused']\n  nameserver-policy: {'authored.test': 'rcode://refused'}\nrules: ['MATCH,DIRECT']\n";
        let ask = |dns: &meow_dns::Resolver, name| {
            let query = dns_query(name, 16);
            let reply = rt
                .block_on(meow_dns::DnsServer::handle_query(&query, dns))
                .unwrap();
            assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 1, "{name}");
            *reply.last().unwrap()
        };

        // Exercise the Builtin startup path, replacing the unrelated
        // default resolvers with synthetic REFUSED pools before packet tests.
        // Even a broken policy can never send a test query off device.
        let builtin_fixture = rt
            .block_on(engine::load_profile_with_policy(
                profile,
                &DnsUpstreams::Builtin,
                &first,
                |stripped| async move {
                    let mut raw = meow_config::parse_raw_yaml(&stripped)?;
                    let dns = raw.dns.as_mut().unwrap();
                    dns.nameserver = Some(vec!["rcode://refused".into()]);
                    dns.default_nameserver = dns.nameserver.clone();
                    dns.proxy_server_nameserver = dns.nameserver.clone();
                    engine::build_startup_config(raw, None).await
                },
            ))
            .unwrap();
        assert_eq!(
            ask(&builtin_fixture.config.dns.resolver, "example.test"),
            b'T'
        );
        assert_eq!(
            ask(&builtin_fixture.config.dns.resolver, "sub.example.test"),
            b'T'
        );

        let first_engine = start_with_policy(
            Some(profile),
            DnsUpstreams::Builtin,
            "ordered-policy-first",
            false,
            first,
        );
        assert_eq!(status().policy_entries, 2);
        // Exact and +. share the apex slot; document-last wins that slot.
        apply(DnsUpstreams::Profile).unwrap();
        assert_eq!(status().policy_entries, 2);
        assert_eq!(ask(&resolver(), "example.test"), b'T');
        assert_eq!(ask(&resolver(), "sub.example.test"), b'T');
        {
            let engine = crate::ENGINE.lock();
            let original = engine
                .as_ref()
                .unwrap()
                .live_dns
                .profile_dns
                .as_ref()
                .unwrap();
            assert_eq!(
                original["nameserver-policy"]["authored.test"],
                "rcode://refused"
            );
            assert!(original["nameserver-policy"].get("example.test").is_none());
        }
        drop(first_engine);
        let second_engine = start_with_policy(
            Some(profile),
            DnsUpstreams::Profile,
            "ordered-policy-second",
            false,
            reversed.clone(),
        );
        assert_eq!(ask(&resolver(), "example.test"), b'U');
        assert_eq!(ask(&resolver(), "sub.example.test"), b'T');
        drop(second_engine);

        let scalar = "dns: legacy-scalar\nrules: ['MATCH,DIRECT']\n";
        let invalid = start_with_policy(
            Some(scalar),
            DnsUpstreams::Builtin,
            "ordered-policy-invalid",
            true,
            reversed,
        );
        let before = resolver();
        let mut persisted = false;
        let error = commit(DnsUpstreams::Inherit, Some(41), || {
            persisted = true;
            Ok(())
        })
        .unwrap_err();
        assert_eq!(
            error.downcast::<DnsIssue>().unwrap(),
            DnsIssue::ResolverRejected
        );
        assert!(!persisted);
        assert!(Arc::ptr_eq(&before, &resolver()));
        assert_eq!(status().mode, Some("builtin"));
        assert_eq!(status().policy_entries, 2);
        drop(invalid);
        uni.abort();
        tni.abort();
    }

    #[test]
    fn builtin_dns_overlays_keep_authored_shape_for_live_and_cold_start() {
        use crate::configuration_override::{
            dns_hosts_yaml, fake_ip_filter_yaml, source_dns_requires_builtin,
        };
        let _serial = SERIAL.lock();
        // The malformed DNS value arrives via an authored YAML merge.
        let authored =
            "defaults: &defaults { dns: scalar }\n<<: *defaults\nrules: ['MATCH,DIRECT']\n";
        let hosts = r#"{"hosts":{"local.test":"192.0.2.65"},"useHosts":true}"#;
        let filter = r#"{"patterns":["+.skip.test"],"mode":"BLACKLIST"}"#;
        for (name, enable_hosts, enable_filter) in [
            ("shape-hosts", true, false),
            ("shape-filter", false, true),
            ("shape-combined", true, true),
        ] {
            let source = source_dns_requires_builtin(authored).unwrap();
            assert!(source);
            assert!(!source_dns_requires_builtin("dns: null\n").unwrap());
            assert!(!source_dns_requires_builtin("dns: {}\n").unwrap());
            let mut runtime = authored.to_owned();
            if enable_hosts {
                runtime =
                    dns_hosts_yaml(&runtime, serde_json::from_str(hosts).unwrap(), true).unwrap();
            }
            if enable_filter {
                runtime =
                    fake_ip_filter_yaml(&runtime, serde_json::from_str(filter).unwrap(), true)
                        .unwrap();
            }
            assert!(!source_dns_requires_builtin(&runtime).unwrap());
            let active =
                start_with_source_shape(Some(&runtime), DnsUpstreams::Builtin, name, source);
            let before = resolver();
            if enable_hosts {
                let query = dns_query("local.test", 1);
                let reply = crate::get_runtime()
                    .block_on(meow_dns::DnsServer::handle_query(&query, &before))
                    .unwrap();
                assert!(reply.ends_with(&[192, 0, 2, 65]));
            }
            if enable_filter {
                let engine = crate::ENGINE.lock();
                let raw = engine.as_ref().unwrap().live_dns.raw_config.read();
                assert_eq!(
                    raw.dns.as_ref().unwrap().fake_ip_filter.as_ref().unwrap(),
                    &["+.skip.test"]
                );
            }
            let primary = nameservers();
            let custom = DnsUpstreams::decode(
                r#"{"version":1,"mode":"custom","upstreams":[{"transport":"udp","endpoint":"127.0.0.1:9","egress":"direct"}]}"#
            ).unwrap();
            for mode in [
                DnsUpstreams::Inherit,
                DnsUpstreams::Profile,
                DnsUpstreams::Cn,
                custom,
            ] {
                let cold = engine::strip_and_inject(authored, mode.clone());
                assert!(cold.is_err());
                let mut persisted = false;
                let err = commit(mode, Some(41), || {
                    persisted = true;
                    Ok(())
                })
                .unwrap_err();
                assert_eq!(
                    err.downcast::<DnsIssue>().unwrap(),
                    DnsIssue::ResolverRejected
                );
                assert!(!persisted);
                assert!(Arc::ptr_eq(&before, &resolver()));
                assert_eq!(nameservers(), primary);
                assert_eq!(status().mode, Some("builtin"));
            }
            drop(active);
        }
        // The actual cold startup loader also rejects that same unmodified scalar.
        let cold = start(authored, DnsUpstreams::Builtin, "shape-cold");
        crate::stop_engine();
        assert_eq!(
            crate::start_engine(None, None, DnsUpstreams::Inherit, 41, false),
            -1
        );
        assert!(crate::ENGINE.lock().is_none());
        drop(cold);
    }

    #[test]
    fn dns_without_a_profile_starts_with_an_independent_pool() {
        let _serial = SERIAL.lock();
        let _engine = start_engine(None, DnsUpstreams::Inherit, "no-dns-profile");
        let applied = status();
        assert!(applied.missing_main);
        assert_eq!(applied.mode, Some("inherit"));
        assert_eq!(applied.primary, ["tcp://1.1.1.1:53", "tcp://8.8.8.8:53"]);
        assert_eq!(applied.primary, applied.bootstrap);
        // Profile/Inherit keeps the separate, direct, encrypted node pool.
        assert_eq!(applied.node.len(), 2);
        assert_ne!(applied.primary, applied.node);
        assert!(applied
            .node
            .iter()
            .all(|endpoint| endpoint.starts_with("https://") && endpoint.ends_with(":443")));
        assert!(resolver()
            .main_nameservers()
            .iter()
            .all(|client| !client.is_proxied()));
    }

    #[test]
    fn dns_disk_commit_failure_preserves_the_resolver_and_the_preference() {
        let _serial = SERIAL.lock();
        let _engine = start(
            "rules: [MATCH,DIRECT]\n",
            DnsUpstreams::Inherit,
            "live-dns-disk",
        );
        let before = resolver();
        let before_status = status();
        let home = crate::HOME_DIR.lock().clone().unwrap();
        let target = std::path::Path::new(&home).join("builtin_dns");
        let stage = target.with_extension("tmp");
        std::fs::write(&target, "profile").unwrap();
        let publish = || std::fs::rename(&stage, &target).map_err(anyhow::Error::from);
        assert!(commit(DnsUpstreams::Cn, Some(41), publish).is_err());
        assert!(Arc::ptr_eq(&before, &resolver()));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "profile");
        let applied = status();
        assert_eq!(applied.mode, Some("inherit"));
        assert!(applied.missing_main);
        assert_eq!(applied.primary, before_status.primary);
        assert_eq!(applied.node, before_status.node);
        assert_eq!(applied.bootstrap, before_status.bootstrap);
        std::fs::write(&stage, r#"{"version":1,"mode":"cn"}"#).unwrap();
        commit(DnsUpstreams::Cn, Some(41), publish).unwrap();
        assert!(!Arc::ptr_eq(&before, &resolver()));
        assert_eq!(status().mode, Some("cn"));
        assert!(std::fs::read_to_string(&target).unwrap().contains("cn"));
    }

    #[test]
    fn dns_commit_rejects_a_different_running_profile_before_persisting() {
        let _serial = SERIAL.lock();
        let _engine = start(
            "rules: [MATCH,DIRECT]\n",
            DnsUpstreams::Inherit,
            "stale-dns-profile",
        );
        let before = resolver();
        let error = commit(DnsUpstreams::Cn, Some(42), || {
            panic!("stale write reached disk")
        })
        .unwrap_err();
        assert_eq!(
            error.downcast::<DnsIssue>().unwrap(),
            DnsIssue::ProfileChanged
        );
        assert_eq!(status().running_profile_id, Some(41));
        assert!(Arc::ptr_eq(&before, &resolver()));
    }

    #[test]
    fn custom_dns_live_switch_sends_tcp_dns_through_the_named_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _serial = SERIAL.lock();
        let rt = crate::get_runtime();
        let listener = rt
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = rt.spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") && headers.len() < 2048 {
                headers.push(stream.read_u8().await.unwrap());
            }
            assert!(headers.starts_with(b"CONNECT 192.0.2.53:5353 HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            let mut query = vec![0; usize::from(stream.read_u16().await.unwrap())];
            stream.read_exact(&mut query).await.unwrap();
            let reply = crate::test_support::txt_reply(&query).unwrap();
            stream.write_u16(reply.len() as u16).await.unwrap();
            stream.write_all(&reply).await.unwrap();
        });
        let _engine = start(&format!("proxies: [{{name: Node, type: http, server: 127.0.0.1, port: {port}}}]\nrules: [MATCH,DIRECT]\n"),
            DnsUpstreams::Inherit, "custom-dns-proxy");
        let custom = DnsUpstreams::decode(
            r#"{
            "version":1,"mode":"custom","upstreams":[
                {"transport":"tcp","endpoint":"192.0.2.53:5353","egress":"proxy","proxy":"Node"}
            ]
        }"#,
        )
        .unwrap();
        apply(custom).unwrap();
        let sent = rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                let query = dns_query("custom-dns.invalid", 16);
                let reply = meow_dns::DnsServer::handle_query(&query, &resolver())
                    .await
                    .unwrap();
                peer.await.unwrap();
                from_the_profile_nameserver(&reply)
            })
            .await
            .unwrap()
        });
        assert!(sent);
        assert_eq!(status().primary, ["tcp://192.0.2.53:5353 (named proxy)"]);
    }

    #[test]
    fn split_dns_binds_a_named_doh_adapter_and_a_separate_direct_resolver() {
        let _serial = SERIAL.lock();
        let profile = "\
proxies: [{name: 'Node & Co', type: socks5, server: 192.0.2.8, port: 1080}]
proxy-groups: [{name: Group, type: select, proxies: [DIRECT, 'Node & Co']}]
dns:
  nameserver: ['udp://192.0.2.53']
  fake-ip-filter: ['*.lan']
  nameserver-policy: {'+.example': 'rcode://success'}
rules: [MATCH,DIRECT]
";
        let mode = |proxy: &str| DnsUpstreams::Split {
            proxy: proxy.into(),
        };
        let _engine = start(profile, mode("Node & Co"), "split-dns");
        let applied = status();
        assert_eq!(applied.mode, Some("split"));
        assert_eq!(applied.primary, ["https://1.1.1.1:443 (named proxy)"]);
        assert_eq!(
            applied.direct,
            ["tcp://119.29.29.29:53", "tcp://223.5.5.5:53"]
        );
        assert_eq!(applied.node, applied.bootstrap);
        assert_eq!(applied.policy_entries, 1);
        let current = resolver();
        assert!(current.main_nameservers()[0].is_proxied());
        let direct = current.direct_resolver().expect("a DIRECT resolver");
        assert!(direct
            .main_nameservers()
            .iter()
            .all(|client| !client.is_proxied()));
        assert!(apply(mode("Group")).is_err());
        assert!(apply(mode("missing")).is_err());
        assert!(Arc::ptr_eq(&current, &resolver()));
        let home = crate::HOME_DIR.lock().clone().unwrap();
        assert_eq!(
            std::fs::read_to_string(std::path::Path::new(&home).join("config.yaml")).unwrap(),
            profile
        );
        assert!(!std::path::Path::new(&home)
            .join("config.android-stripped.yaml")
            .exists());
    }
}
