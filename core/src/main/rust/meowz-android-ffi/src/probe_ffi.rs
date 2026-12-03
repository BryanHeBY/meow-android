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

static JOBS: LazyLock<Mutex<HashMap<jlong, Arc<Probe>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn run(id: jlong, proxy: &str, kind: &str, arg: &str) -> anyhow::Result<String> {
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
        let run = slot
            .as_ref()
            .filter(|run| run.ready())
            .ok_or_else(|| anyhow::anyhow!("The engine is stopped"))?;
        let mut jobs = JOBS.lock();
        let Entry::Vacant(entry) = jobs.entry(id) else {
            anyhow::bail!("Duplicate proxy probe ID");
        };
        let mut handle = ptr::null_mut();
        status(
            unsafe { meowz_engine_probe_start(run.engine, input(&request), &mut handle) },
            "Start proxy probe",
        )?;
        let probe = Arc::new(Probe(handle));
        entry.insert(probe.clone());
        probe
    };
    let result = output(|buffer, capacity, required| unsafe {
        meowz_probe_wait(probe.0, 16_000, buffer, capacity, required)
    });
    JOBS.lock().remove(&id);
    if result.is_err() {
        unsafe { meowz_probe_cancel(probe.0) };
    }
    result
}

core_jni! { fn nativeProbeProxy(mut env: JNIEnv, _class: JClass, id: jlong, proxy: JString,
    kind: JString, argument: JString) -> jstring {
    let result = (|| {
        let (proxy, kind, argument) = (read(&mut env, &proxy)?, read(&mut env, &kind)?, read(&mut env, &argument)?);
        run(id, &proxy, &kind, &argument)
    })();
    string(&env, result.unwrap_or_else(|error| json!({"error": error.to_string(), "code": "failed"}).to_string()))
} }

core_jni! { fn nativeCancelProxyProbe(_env: JNIEnv, _class: JClass, id: jlong) {
    if let Some(probe) = JOBS.lock().get(&id) {
        unsafe { meowz_probe_cancel(probe.0) };
    }
} }
