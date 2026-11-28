//! A switch of the network the engine's sockets go out on, which the app
//! hears of through `DefaultNetwork` in `MeowInstance`.
//!
//! A protected socket stays on the network it connected on, so what the
//! engine opened before the switch is cut off with that network, or left on
//! one no longer in use: an app's connection hangs until it times out, and a
//! pooled session (QUIC, mux, smux, a Snell pool) holds the requests sent
//! through it meanwhile. It is all torn down at once instead, as meow-api
//! does when the outbound interface binding changes, so the apps and the
//! engine redial on the new network.

use crate::logbook::NETWORK_CHANGE;
use crate::{get_runtime, ENGINE};
use jni::objects::{JClass, JString};
use jni::JNIEnv;
use meow_common::logbook::{self, Level};
use meow_tunnel::{OutboundFlush, TrackedTcp};
use parking_lot::Mutex;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

/// Admission stays cheap on the connectivity callback. Only the final,
/// synchronous effects wait for each other (and for teardown of this run).
#[derive(Default)]
pub(crate) struct ResetFence {
    latest: AtomicU64,
    retired: Mutex<bool>,
}

impl ResetFence {
    fn advance(&self) -> u64 {
        self.latest.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
    }

    fn is_latest(&self, epoch: u64) -> bool {
        self.latest.load(Ordering::Acquire) == epoch
    }

    fn apply(&self, epoch: u64, flush: impl FnOnce()) {
        let retired = self.retired.lock();
        if !*retired && self.is_latest(epoch) {
            flush();
        }
    }

    pub(crate) fn retire(&self) {
        *self.retired.lock() = true;
    }
}

/// The engine's sockets now go out on `network` (`Wi-Fi 324`): see
/// [`reset`]. Returns at once.
#[no_mangle]
pub extern "system" fn Java_io_github_madeye_meow_core_MeowCore_nativeResetOutboundForRun(
    mut env: JNIEnv,
    _class: JClass,
    run_ticket: JString,
    network: JString,
) {
    let Ok(run_ticket) = env.get_string(&run_ticket) else {
        return;
    };
    let run_ticket = run_ticket.to_string_lossy();
    let network: String = env.get_string(&network).map(Into::into).unwrap_or_default();
    let _ = reset(&run_ticket, network);
}

/// Spawns the teardown on the engine's runtime: tracked TCP flows (the
/// apps' connections through the TUN among them) and UDP sessions are
/// closed, pooled upstream DNS connections dropped, and the pooled sessions
/// of every proxy and group reset, provider members no group uses included.
/// Recorded as a [`NETWORK_CHANGE`]. `None` for callbacks outside this run.
fn reset(run_ticket: &str, network: String) -> Option<tokio::task::JoinHandle<()>> {
    let (tunnel, providers, fence, epoch) = {
        let engine = ENGINE.lock();
        let engine = engine.as_ref()?;
        let controller = &engine.controllers.as_ref()?.app_controller;
        if !controller.matches_run(run_ticket.as_bytes()) {
            return None;
        }
        (
            engine.tunnel.clone(),
            Arc::clone(&engine.proxy_providers),
            Arc::clone(&engine.outbound_reset),
            engine.outbound_reset.advance(),
        )
    };
    Some(get_runtime().spawn(async move {
        if !fence.is_latest(epoch) {
            return;
        }
        // Gather providers before taking the effect fence, so neither a
        // provider lookup nor a shard lock can delay stop under that fence.
        let members: Vec<_> = providers
            .iter()
            .flat_map(|entry| entry.value().proxies())
            .collect();
        fence.apply(epoch, || {
            let flush = tunnel.flush_for_outbound_interface_change(TrackedTcp::Cancel, members);
            logbook::event(NETWORK_CHANGE, Level::Info, message(&network, flush))
                .field("tcp", flush.tcp)
                .field("udp", flush.udp)
                .field("dns", flush.dns)
                .field("adapters", flush.adapters)
                .record();
        });
    }))
}

fn message(network: &str, flush: OutboundFlush) -> String {
    format!(
        "The engine moved to {network}: it closed {} and {}, dropped {} and reset the \
         sessions of {}.",
        count(flush.tcp, "TCP connection", "TCP connections"),
        count(flush.udp, "UDP session", "UDP sessions"),
        count(flush.dns, "pooled DNS connection", "pooled DNS connections"),
        count(flush.adapters, "proxy or group", "proxies and groups"),
    )
}

fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::SERIAL;
    use meow_common::logbook::Query;

    #[test]
    fn only_the_latest_epoch_can_commit_effects_and_retirement_revokes_it() {
        let fence = ResetFence::default();
        let old = fence.advance();
        let next = fence.advance();
        fence.apply(old, || panic!("a newer request replaced this reset"));
        let mut ran = false;
        fence.apply(next, || ran = true);
        assert!(ran);
        fence.retire();
        fence.apply(next, || panic!("a stopped run must not touch shared state"));
    }

    #[test]
    fn the_message_counts_what_was_torn_down() {
        let flush = OutboundFlush {
            tcp: 1,
            udp: 0,
            dns: 2,
            adapters: 1,
        };
        assert_eq!(
            message("Wi-Fi 324", flush),
            "The engine moved to Wi-Fi 324: it closed 1 TCP connection and 0 UDP sessions, \
             dropped 2 pooled DNS connections and reset the sessions of 1 proxy or group."
        );
    }

    #[test]
    fn a_switch_tears_down_the_running_engines_outbound_and_is_recorded() {
        let _serial = SERIAL.lock();
        // Another test's engine may have left its logbook installed.
        logbook::uninstall();
        let ticket = "a".repeat(64);
        assert!(
            reset(&ticket, "Wi-Fi 324".into()).is_none(),
            "no engine runs"
        );

        // `<dir>/meow`, as the app's `no_backup/meow`.
        let dir = std::env::temp_dir().join(format!("meow-outbound-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let home = dir.join("meow");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("config.yaml"), "rules:\n  - MATCH,DIRECT\n").unwrap();
        *crate::HOME_DIR.lock() = Some(home.to_str().unwrap().to_string());
        let started = crate::start_engine(
            Some(crate::ControllerConfig {
                dashboard_addr: "127.0.0.1:0".into(),
                dashboard_secret: "test-dashboard".into(),
                capability: ticket.clone(),
            }),
            None,
            crate::engine::DnsUpstreams::Builtin,
            0,
            false,
        );
        let error = crate::get_error();
        let stale = reset(&"b".repeat(64), "stale callback".into());
        let reset = reset(&ticket, "Wi-Fi 324".into()).map(|task| get_runtime().block_on(task));
        crate::stop_engine();
        *crate::HOME_DIR.lock() = None;
        logbook::uninstall();
        assert!(started > 0, "{error}");
        assert!(stale.is_none(), "a different run's callback must not queue");
        assert!(reset.expect("an engine runs").is_ok());

        let query = Query {
            kind: Some(NETWORK_CHANGE.into()),
            ..Query::default()
        };
        let page = logbook::read(&home.join(logbook::DIR_NAME), &query).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let [entry] = page.entries.as_slice() else {
            panic!("one entry: {:?}", page.entries);
        };
        assert_eq!(entry.level, Level::Info);
        assert!(
            entry.message.starts_with(
                "The engine moved to Wi-Fi 324: it closed 0 TCP connections and 0 UDP sessions"
            ),
            "{}",
            entry.message
        );
        for field in ["tcp", "udp", "dns", "adapters"] {
            assert!(entry.fields[field].is_u64(), "{field}: {:?}", entry.fields);
        }
    }
}
