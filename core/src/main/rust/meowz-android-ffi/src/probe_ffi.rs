use crate::{ffi::*, read, string, RUN};
use jni::{
    objects::{JClass, JString},
    sys::{jlong, jstring},
    JNIEnv,
};
use parking_lot::Mutex;
use serde_json::json;
use std::{
    collections::{hash_map::Entry, HashMap},
    ptr,
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

struct Probe(*mut meowz_probe);
// Calls on a probe can run concurrently. Its last owner releases the handle.
unsafe impl Send for Probe {}
unsafe impl Sync for Probe {}

impl Drop for Probe {
    fn drop(&mut self) {
        unsafe { meowz_probe_release(self.0) };
    }
}

enum Job {
    Cancelled(Instant),
    Running(Arc<Probe>),
}

static JOBS: LazyLock<Mutex<HashMap<jlong, Job>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn failure(code: &str, message: &str) -> String {
    json!({ "code": code, "error": message }).to_string()
}

fn prune_pending(jobs: &mut HashMap<jlong, Job>) {
    jobs.retain(|_, job| match job {
        Job::Cancelled(at) => at.elapsed() < Duration::from_secs(300),
        Job::Running(_) => true,
    });
}

fn run(id: jlong, proxy: &str, kind: &str, arg: &str) -> String {
    let mut request = json!({"kind": kind, "timeout_ms": 15_000});
    if !proxy.is_empty() {
        request["proxy"] = json!(proxy);
    }
    if kind == "http-get" {
        request["url"] = json!(arg);
    }
    let request = request.to_string();
    let probe = {
        let slot = RUN.lock();
        let mut jobs = JOBS.lock();
        prune_pending(&mut jobs);
        if matches!(jobs.get(&id), Some(Job::Cancelled(_))) {
            jobs.remove(&id);
            return failure("cancelled", "the probe was cancelled");
        }
        let Some(run) = slot.as_ref().filter(|run| run.ready()) else {
            return failure("engine-stopped", "the engine is not running");
        };
        let Entry::Vacant(entry) = jobs.entry(id) else {
            return failure("bad-request", "duplicate proxy probe ID");
        };
        let mut handle = ptr::null_mut();
        let status = unsafe { meowz_engine_probe_start(run.engine, input(&request), &mut handle) };
        match status as u32 {
            MEOWZ_OK => {}
            MEOWZ_INVALID => return failure("bad-request", "invalid proxy probe request"),
            MEOWZ_CLOSED => return failure("engine-stopped", "the engine is not running"),
            _ => return failure("failed", &format!("could not start proxy probe ({status})")),
        }
        let probe = Arc::new(Probe(handle));
        entry.insert(Job::Running(probe.clone()));
        probe
    };
    let result = output(|buffer, capacity, required| unsafe {
        meowz_probe_wait(probe.0, 16_000, buffer, capacity, required)
    });
    JOBS.lock().remove(&id);
    if result.is_err() {
        unsafe { meowz_probe_cancel(probe.0) };
    }
    result.unwrap_or_else(|error| failure("failed", &error.to_string()))
}

core_jni! { fn nativeProbeProxy(mut env: JNIEnv, _class: JClass, id: jlong, proxy: JString,
    kind: JString, argument: JString) -> jstring {
    let result = (|| {
        let (proxy, kind, argument) = (read(&mut env, &proxy)?, read(&mut env, &kind)?, read(&mut env, &argument)?);
        Ok::<_, jni::errors::Error>(run(id, &proxy, &kind, &argument))
    })();
    string(&env, result.unwrap_or_else(|error| failure("bad-request", &error.to_string())))
} }

core_jni! { fn nativeCancelProxyProbe(_env: JNIEnv, _class: JClass, id: jlong) {
    let mut jobs = JOBS.lock();
    prune_pending(&mut jobs);
    match jobs.entry(id) {
        Entry::Occupied(entry) => {
            if let Job::Running(probe) = entry.get() {
                unsafe { meowz_probe_cancel(probe.0) };
            }
        }
        Entry::Vacant(entry) => {
            entry.insert(Job::Cancelled(Instant::now()));
        }
    }
} }
