use anyhow::{bail, Result};
use serde::Deserialize;
use serde_yaml::{Mapping, Value};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DnsIssue {
    InvalidSettings,
    ProfileChanged,
    Pending,
    ProfileUnavailable,
    ProxyUnavailable,
    SplitUnavailable,
    ResolverRejected,
    GeoIpUnavailable,
    SaveFailed,
}

impl std::fmt::Display for DnsIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::InvalidSettings => "INVALID_SETTINGS",
            Self::ProfileChanged => "PROFILE_CHANGED",
            Self::Pending => "PENDING",
            Self::ProfileUnavailable => "PROFILE_UNAVAILABLE",
            Self::ProxyUnavailable => "PROXY_UNAVAILABLE",
            Self::SplitUnavailable => "SPLIT_UNAVAILABLE",
            Self::ResolverRejected => "RESOLVER_REJECTED",
            Self::GeoIpUnavailable => "GEOIP_UNAVAILABLE",
            Self::SaveFailed => "SAVE_FAILED",
        };
        f.write_str(name)
    }
}

impl std::error::Error for DnsIssue {}

pub(crate) const CN_NAMESERVERS: &[&str] = &["tcp://119.29.29.29", "tcp://223.5.5.5"];
// IP authorities are certificate-validated without needing a lookup through
// the node they are being used to resolve. No plaintext backup is added.
// These app-provided entries use HTTPS over TCP even when the profile prefers
// HTTP/3. Leave all explicitly authored transports and global settings alone.
const PROFILE_NODE_NAMESERVERS: &[&str] = &[
    "https://223.5.5.5/dns-query?h3=false",
    "https://120.53.53.53/dns-query?h3=false",
];
const NEUTRAL_NAMESERVERS: &[&str] = &["tcp://1.1.1.1", "tcp://8.8.8.8"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DnsUpstreams {
    Inherit,
    Profile,
    Builtin,
    Cn,
    Split { proxy: String },
    Custom(Vec<Upstream>),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Upstream {
    transport: Transport,
    endpoint: String,
    egress: Egress,
    #[serde(default)]
    proxy: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Transport {
    Udp,
    Tcp,
    Tls,
    Https,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Egress {
    Direct,
    Proxy,
}

impl DnsUpstreams {
    pub(crate) fn decode_scoped(wire: &str) -> Result<(Self, Option<i64>)> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "camelCase")]
        struct Preference {
            version: u8,
            mode: String,
            #[serde(default)]
            split_proxy: String,
            #[serde(default)]
            upstreams: Vec<Upstream>,
            profile_id: Option<i64>,
        }
        if wire.len() > 16_384 {
            bail!("DNS preference is too large");
        }
        let pref: Preference =
            serde_json::from_str(wire).map_err(|_| anyhow::anyhow!("Invalid DNS preference"))?;
        if pref.version != 1 {
            bail!("Unsupported DNS preference version");
        }
        let mode = match pref.mode.as_str() {
            "inherit" => Self::Inherit,
            "profile" => Self::Profile,
            "builtin" => Self::Builtin,
            "cn" => Self::Cn,
            "split" => {
                validate_proxy_name(&pref.split_proxy)?;
                Self::Split {
                    proxy: pref.split_proxy,
                }
            }
            "custom" => {
                if !(1..=6).contains(&pref.upstreams.len()) {
                    bail!("Enter between one and six DNS upstreams");
                }
                for (index, upstream) in pref.upstreams.iter().enumerate() {
                    upstream
                        .entry()
                        .map_err(|e| anyhow::anyhow!("DNS upstream {}: {e}", index + 1))?;
                }
                Self::Custom(pref.upstreams)
            }
            _ => bail!("Unknown DNS mode"),
        };
        Ok((mode, pref.profile_id))
    }

    pub(crate) fn require_scope(&self, owner: Option<i64>, selected: i64) -> Result<()> {
        if self.requires_profile() {
            let owner = owner.filter(|&id| id > 0).ok_or(DnsIssue::Pending)?;
            if owner != selected {
                bail!(DnsIssue::ProfileUnavailable);
            }
        }
        Ok(())
    }

    pub(crate) fn requires_profile(&self) -> bool {
        self.proxy_targets().next().is_some()
    }

    pub(crate) fn check_android_support(&self) -> Result<()> {
        // Android's UDP bridge resolves fake-IP destinations before the core
        // classifies the flow. The pinned core cannot return the resulting NAT
        // key to this bridge after classifying, so Split stays unavailable.
        if matches!(self, Self::Split { .. }) {
            bail!(DnsIssue::SplitUnavailable);
        }
        Ok(())
    }

    pub(crate) fn mode(&self) -> &'static str {
        match self {
            Self::Inherit => "inherit",
            Self::Profile => "profile",
            Self::Builtin => "builtin",
            Self::Cn => "cn",
            Self::Split { .. } => "split",
            Self::Custom(_) => "custom",
        }
    }

    fn proxy_targets(&self) -> impl Iterator<Item = (&str, bool)> {
        let split = match self {
            Self::Split { proxy } => Some((proxy.as_str(), false)),
            _ => None,
        };
        let custom = match self {
            Self::Custom(upstreams) => upstreams.as_slice(),
            _ => &[],
        };
        split.into_iter().chain(custom.iter().filter_map(|server| {
            (server.egress == Egress::Proxy)
                .then_some((server.proxy.as_str(), server.transport == Transport::Udp))
        }))
    }
}

fn validate_proxy_name(proxy: &str) -> Result<()> {
    if proxy.is_empty()
        || proxy.len() > 256
        || proxy.trim() != proxy
        || proxy.chars().any(char::is_control)
    {
        bail!("Enter the exact proxy node name");
    }
    Ok(())
}

fn proxy_parameter(proxy: &str) -> String {
    use std::fmt::Write;
    let mut encoded = String::new();
    for byte in proxy.bytes() {
        write!(encoded, "%{byte:02X}").expect("writing to a String");
    }
    encoded
}

impl Upstream {
    fn entry(&self) -> Result<String> {
        let endpoint = self.endpoint.as_str();
        if endpoint.is_empty()
            || endpoint.len() > 512
            || !endpoint.is_ascii()
            || endpoint
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            || endpoint.contains(['@', '?', '#', '\\'])
        {
            bail!("Enter a hostname or IP, optionally with a port or DoH path");
        }
        let (authority, path) = endpoint.split_once('/').unwrap_or((endpoint, ""));
        if self.transport != Transport::Https && authority != endpoint {
            bail!("Only DoH accepts a path");
        }
        if path
            .bytes()
            .any(|b| !b.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:/%".contains(&b))
            || path.match_indices('%').any(|(i, _)| {
                path.as_bytes()
                    .get(i + 1..i + 3)
                    .is_none_or(|digits| !digits.iter().all(u8::is_ascii_hexdigit))
            })
        {
            bail!("Invalid DoH path");
        }
        let scheme = match self.transport {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
            Transport::Tls => "tls",
            Transport::Https => "https",
        };
        let mut entry = format!("{scheme}://{endpoint}");
        let url =
            url::Url::parse(&entry).map_err(|_| anyhow::anyhow!("Invalid DNS host or port"))?;
        match url.host() {
            Some(url::Host::Domain(host)) if !valid_hostname(host) => bail!("Invalid DNS hostname"),
            None => bail!("Invalid DNS host or port"),
            _ if url.port() == Some(0) || authority.ends_with(':') => bail!("Invalid DNS port"),
            _ => {}
        }
        if self.egress == Egress::Proxy {
            validate_proxy_name(&self.proxy)?;
            if matches!(self.transport, Transport::Udp | Transport::Tcp) {
                entry.push('#');
                // The core does not percent-decode plain proxy tags.
                entry.push_str(&self.proxy);
            } else {
                entry.push_str("?proxy=");
                entry.push_str(&proxy_parameter(&self.proxy));
            }
        }
        if self.transport == Transport::Https {
            entry.push_str(if self.egress == Egress::Proxy {
                "&h3=false"
            } else {
                "?h3=false"
            });
        }
        Ok(entry)
    }
}

fn valid_hostname(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    !host.is_empty()
        && host.len() <= 253
        && !(host.contains('.') && host.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
        && (host.parse::<IpAddr>().is_ok()
            || host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
}

pub(crate) fn fake_ip_filter_mode_supported(mode: Option<&Value>) -> bool {
    mode.is_none_or(|mode| {
        mode.is_null()
            || matches!(
                mode.as_str(),
                Some("blacklist" | "black-list" | "whitelist" | "white-list")
            )
    })
}

// Mirror the pin's DomainTrie token normalization before inheriting a
// policy into Built-in DNS. Strict profile validation otherwise raises on
// a dead label, an error Built-in did not inherit before this feature.
fn inherited_fake_ip_pattern_valid(value: &Value) -> bool {
    value.as_str().is_some_and(|key| {
        let key = key.trim();
        let domain = key
            .strip_prefix("+.")
            .or_else(|| key.strip_prefix("*."))
            .or_else(|| key.strip_prefix('.'))
            .unwrap_or(key)
            .trim_end_matches('.');
        !domain.is_empty() && domain.split('.').all(|label| !label.is_empty())
    })
}

pub(crate) fn engine_dns_block(
    profile: Option<Value>,
    mode: &DnsUpstreams,
    policy: &crate::nameserver_policy_override::NameserverPolicyOverride,
) -> Result<Mapping> {
    let mut dns = match (mode, profile) {
        // Built-in changes upstreams, not local DNS record/synthesis policy.
        // Do not carry any authored upstream or sockets into this branch.
        (DnsUpstreams::Builtin, profile) => {
            let mut dns = Mapping::new();
            if let Some(enabled) = profile
                .as_ref()
                .and_then(|value| value.get("use-hosts"))
                .and_then(Value::as_bool)
            {
                dns.insert("use-hosts".into(), enabled.into());
            }
            // Preserve supported local policy as a pair. Never drop an
            // unsupported mode alone: doing so would reinterpret its list.
            let filter_mode = profile
                .as_ref()
                .and_then(|value| value.get("fake-ip-filter-mode"));
            let filter = profile
                .as_ref()
                .and_then(|value| value.get("fake-ip-filter"));
            let valid_list = filter.is_none_or(|value| {
                value.is_null()
                    || value
                        .as_sequence()
                        .is_some_and(|list| list.iter().all(inherited_fake_ip_pattern_valid))
            });
            if fake_ip_filter_mode_supported(filter_mode) && valid_list {
                if let Some(filter) = filter {
                    dns.insert("fake-ip-filter".into(), filter.clone());
                }
                if let Some(mode) = filter_mode {
                    dns.insert("fake-ip-filter-mode".into(), mode.clone());
                }
            }
            dns
        }
        (_, None | Some(Value::Null)) => Mapping::new(),
        (_, Some(Value::Mapping(dns))) => {
            // Expand before checking for absent keys. The live rebuild then
            // sees the same inherited lists as startup.
            let mut block = Value::Mapping(dns);
            block
                .apply_merge()
                .map_err(|_| anyhow::anyhow!("Invalid DNS YAML merge"))?;
            match block {
                Value::Mapping(dns) => dns,
                _ => unreachable!(),
            }
        }
        _ => bail!("The profile DNS section must be a mapping"),
    };
    for (key, value) in [
        ("enable", true.into()),
        ("listen", "".into()),
        ("enhanced-mode", "fake-ip".into()),
        ("fake-ip-range", "28.0.0.0/8".into()),
    ] {
        dns.insert(key.into(), value);
    }
    policy.apply_fallback(&mut dns);
    match mode {
        DnsUpstreams::Builtin => {
            set(&mut dns, "nameserver", CN_NAMESERVERS.iter().copied());
            set(
                &mut dns,
                "default-nameserver",
                CN_NAMESERVERS.iter().copied(),
            );
        }
        DnsUpstreams::Cn => set(&mut dns, "nameserver", CN_NAMESERVERS.iter().copied()),
        DnsUpstreams::Split { proxy } => {
            if has_list(&dns, "fallback")
                || dns
                    .get("direct-nameserver-follow-policy")
                    .and_then(Value::as_bool)
                    == Some(true)
            {
                bail!("Split DNS conflicts with the profile DNS fallback or DIRECT policy");
            }
            // Rule-following DNS is absent in the pin. Only the core's
            // dedicated DIRECT slot and a named DoH adapter are used here.
            set(
                &mut dns,
                "nameserver",
                [format!(
                    "https://1.1.1.1/dns-query#cloudflare-dns.com?proxy={}&h3=false",
                    proxy_parameter(proxy)
                )],
            );
            set(
                &mut dns,
                "direct-nameserver",
                CN_NAMESERVERS.iter().copied(),
            );
            set(
                &mut dns,
                "default-nameserver",
                NEUTRAL_NAMESERVERS.iter().copied(),
            );
            set(
                &mut dns,
                "proxy-server-nameserver",
                NEUTRAL_NAMESERVERS.iter().copied(),
            );
        }
        DnsUpstreams::Custom(upstreams) => set(
            &mut dns,
            "nameserver",
            upstreams
                .iter()
                .map(Upstream::entry)
                .collect::<Result<Vec<_>>>()?,
        ),
        DnsUpstreams::Inherit | DnsUpstreams::Profile => {}
    }
    let missing_main = !has_list(&dns, "nameserver");
    for key in ["nameserver", "default-nameserver"] {
        if !has_list(&dns, key) {
            set(&mut dns, key, NEUTRAL_NAMESERVERS.iter().copied());
        }
    }
    if matches!(mode, DnsUpstreams::Inherit | DnsUpstreams::Profile) {
        // Preserve authored lists and policies, even if explicitly empty.
        // Both entry paths have already expanded YAML merges above.
        if !dns.contains_key("proxy-server-nameserver")
            && !dns.contains_key("proxy-server-nameserver-policy")
        {
            set(
                &mut dns,
                "proxy-server-nameserver",
                PROFILE_NODE_NAMESERVERS.iter().copied(),
            );
        }
    } else if (missing_main || mode.proxy_targets().next().is_some())
        && !has_list(&dns, "proxy-server-nameserver")
    {
        set(
            &mut dns,
            "proxy-server-nameserver",
            NEUTRAL_NAMESERVERS.iter().copied(),
        );
    }
    policy.apply(&mut dns);
    // An override that uses a node must never change that node's own lookup
    // into a lookup routed through itself. Reject tagged node pools/policies
    // before any bootstrap lookup. Subscription mode keeps its own policy.
    if missing_main || mode.requires_profile() {
        let independent = |entry: &Value| -> bool {
            entry.as_str().is_some_and(|entry| {
                // The core validates the complete URL. Reject adapter tags
                // here before a bootstrap query could recurse through a node.
                let scheme = entry.split_once("://").map(|(scheme, _)| scheme);
                match scheme {
                    Some("https" | "tls" | "quic") => url::Url::parse(entry).is_ok_and(|url| {
                        !url.query_pairs().any(|(key, _)| key == "proxy")
                            && !url.fragment().is_some_and(|fragment| {
                                fragment.split('?').any(|part| part.starts_with("proxy="))
                            })
                    }),
                    _ => !entry.contains('#'),
                }
            })
        };
        let independent_list = |value: &Value| {
            value.as_sequence().map_or_else(
                || independent(value),
                |entries| entries.iter().all(independent),
            )
        };
        if !dns
            .get("proxy-server-nameserver")
            .filter(|v| !v.is_null())
            .is_none_or(independent_list)
            || !dns
                .get("proxy-server-nameserver-policy")
                .filter(|v| !v.is_null())
                .is_none_or(|value| {
                    value
                        .as_mapping()
                        .is_some_and(|map| map.values().all(independent_list))
                })
        {
            bail!("Node DNS must use independent upstreams for this mode");
        }
    }
    Ok(dns)
}

fn set(dns: &mut Mapping, key: &str, entries: impl IntoIterator<Item = impl Into<Value>>) {
    dns.insert(
        key.into(),
        Value::Sequence(entries.into_iter().map(Into::into).collect()),
    );
}

pub(crate) fn has_list(dns: &Mapping, key: &str) -> bool {
    match dns.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::Sequence(list)) => !list.is_empty(),
        Some(_) => true,
    }
}

/// Keep transport/authority, using neither the URL path nor any settings
/// embedded in parameters, fragments or userinfo.
pub(crate) fn safe_endpoint(raw: &str) -> String {
    let plain = raw.split_once("://").is_none();
    let url = if plain {
        format!("udp://{raw}")
    } else {
        raw.to_owned()
    };
    let Ok(url) = url::Url::parse(&url) else {
        return "[redacted upstream]".into();
    };
    let scheme = url.scheme();
    let default_port = match scheme {
        "udp" | "tcp" => 53,
        "tls" | "quic" => 853,
        "https" => 443,
        "rcode" => return "DNS response code".into(),
        _ => return "[redacted upstream]".into(),
    };
    let Some(host) = url.host() else {
        return "[redacted upstream]".into();
    };
    format!("{scheme}://{host}:{}", url.port().unwrap_or(default_port))
}
