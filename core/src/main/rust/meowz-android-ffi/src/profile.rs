use crate::{
    dns_override::{engine_dns_block, DnsIssue, DnsUpstreams},
    ffi,
    nameserver_policy_override::NameserverPolicyOverride,
};
use anyhow::{bail, Context, Result};
use serde_yaml::{Mapping, Value};
use std::io;

pub fn parse_on_stack<F, T>(yaml: &str, parse: F) -> io::Result<T>
where
    F: FnOnce(&str) -> T + Send,
    T: Send,
{
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("android-yaml".into())
            .stack_size(8 * 1024 * 1024)
            .spawn_scoped(scope, move || parse(yaml))
            .map(|handle| match handle.join() {
                Ok(value) => value,
                Err(payload) => std::panic::resume_unwind(payload),
            })
    })
}

pub fn mapping(yaml: &str) -> Result<Mapping> {
    let mut doc: Value = serde_yaml::from_str(yaml).context("Invalid profile YAML")?;
    doc.apply_merge().context("Invalid profile YAML merge")?;
    match doc {
        Value::Mapping(map) => Ok(map),
        _ => bail!("The profile must be a YAML mapping"),
    }
}

pub fn stripped(yaml: &str) -> Result<Mapping> {
    let mut map = mapping(yaml)?;
    for key in [
        "port",
        "socks-port",
        "mixed-port",
        "tproxy-port",
        "listeners",
        "sniffer",
        "subscriptions",
        "external-controller",
        "external-controller-tls",
    ] {
        map.remove(key);
    }
    if !map.contains_key("connection-notes") {
        map.insert("connection-notes".into(), true.into());
    }
    Ok(map)
}

pub fn dns_flags(mode: &DnsUpstreams, policy: &NameserverPolicyOverride) -> u32 {
    proxy_flags(mode)
        | if policy.uses_prepared_geoip() {
            ffi::MEOWZ_DNS_REQUIRE_FALLBACK_GEOIP
        } else {
            0
        }
}

pub fn proxy_flags(mode: &DnsUpstreams) -> u32 {
    if mode.requires_profile() {
        ffi::MEOWZ_DNS_REQUIRE_PRIMARY_PROXY_CAPABILITIES
    } else {
        0
    }
}

pub fn dns_error(code: ffi::meowz_status) -> DnsIssue {
    match code as u32 {
        ffi::MEOWZ_DNS_GEOIP_UNAVAILABLE => DnsIssue::GeoIpUnavailable,
        ffi::MEOWZ_DNS_PROXY_UNAVAILABLE | ffi::MEOWZ_DNS_PROXY_UDP_UNSUPPORTED => {
            DnsIssue::ProxyUnavailable
        }
        ffi::MEOWZ_EXPIRED => DnsIssue::ProfileChanged,
        _ => DnsIssue::ResolverRejected,
    }
}

pub fn validate(
    yaml: &str,
    home: &str,
    flags: u32,
    snapshot: Option<&crate::fallback_geoip::Snapshot>,
) -> Result<()> {
    let mut error = ffi::Diagnostic::default();
    let code = error.call(|buffer, capacity, required| unsafe {
        ffi::meowz_config_validate_ex(
            ffi::input(yaml),
            ffi::input(home),
            flags,
            snapshot.map_or(std::ptr::null(), |reader| reader.as_ptr()),
            buffer,
            capacity,
            required,
        )
    });
    if code == ffi::OK {
        return Ok(());
    }
    match code as u32 {
        ffi::MEOWZ_DNS_GEOIP_UNAVAILABLE
        | ffi::MEOWZ_DNS_PROXY_UNAVAILABLE
        | ffi::MEOWZ_DNS_PROXY_UDP_UNSUPPORTED => Err(dns_error(code).into()),
        _ => {
            let detail = error.message();
            anyhow::ensure!(
                !detail.is_empty(),
                "Could not validate the profile (MeowZ status {code})"
            );
            bail!("{detail}");
        }
    }
}

pub fn prepare(
    yaml: &str,
    mode: &DnsUpstreams,
    policy: &NameserverPolicyOverride,
) -> Result<(Mapping, Option<Value>)> {
    let mut map = stripped(yaml)?;
    let profile_dns = map.remove("dns");
    let dns = engine_dns_block(profile_dns.clone(), mode, policy)?;
    map.insert("dns".into(), Value::Mapping(dns));
    Ok((map, profile_dns))
}
