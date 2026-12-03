use crate::{ffi::*, read, string, Run, RUN};
use jni::{
    objects::{JClass, JString},
    sys::{jboolean, jint, jlong, jstring, JNI_FALSE},
    JNIEnv,
};
use parking_lot::Mutex;
use serde_json::{json, Map, Value};

struct TrafficContext {
    label: String,
    offset: i32,
    next: i64,
    next_offset: i32,
}

static TRAFFIC: Mutex<TrafficContext> = Mutex::new(TrafficContext {
    label: String::new(),
    offset: 0,
    next: 0,
    next_offset: 0,
});

pub fn set_label(label: &str) {
    TRAFFIC.lock().label = label.to_owned();
}

pub fn apply_context(run: &Run) {
    let traffic = TRAFFIC.lock();
    unsafe {
        meowz_engine_set_traffic_context(
            run.engine,
            run.network_generation,
            input(&traffic.label),
            traffic.offset,
            traffic.next,
            traffic.next_offset,
        )
    };
}

fn error(error: impl std::fmt::Display) -> String {
    json!({"error": error.to_string()}).to_string()
}

core_jni! { fn nativeReadLogbook(mut env: JNIEnv, _class: JClass, home: JString, before: jlong,
    since: jlong, limit: jint, level: JString, kind: JString) -> jstring {
    let result = (|| -> anyhow::Result<String> {
        let home = read(&mut env, &home)?;
        let mut query = Map::new();
        for (key, n) in [("before", before), ("since", since), ("limit", i64::from(limit))] {
            if n > 0 { query.insert(key.into(), json!(n)); }
        }
        for (key, val) in [("level", level), ("kind", kind)] {
            let val = read(&mut env, &val)?;
            if !val.is_empty() { query.insert(key.into(), json!(val)); }
        }
        let query = Value::Object(query).to_string();
        output(|buffer, cap, required| unsafe { meowz_history_read_events(input(&home), input(&query), buffer, cap, required) })
    })();
    string(&env, result.unwrap_or_else(error))
} }

core_jni! { fn nativeReadTraffic(mut env: JNIEnv, _class: JClass, home: JString, from: JString,
    to: JString, by: JString, host: JString, app: JString, policy: JString, interface: JString) -> jstring {
    let result = (|| -> anyhow::Result<String> {
        let home = read(&mut env, &home)?;
        let mut query = json!({"from": read(&mut env, &from)?, "to": read(&mut env, &to)?, "by": read(&mut env, &by)?});
        for (key, val) in [("host", host), ("app", app), ("policy", policy), ("interface", interface)] {
            let val = read(&mut env, &val)?;
            if !val.is_empty() { query[key] = json!(val); }
        }
        let query = query.to_string();
        output(|buffer, cap, required| unsafe { meowz_history_read_traffic(input(&home), input(&query), buffer, cap, required) })
    })();
    string(&env, result.unwrap_or_else(error))
} }

core_jni! { fn nativeClearTraffic(mut env: JNIEnv, _class: JClass, home: JString) -> jboolean {
    let Ok(home) = read(&mut env, &home) else { return JNI_FALSE; };
    let slot = RUN.lock();
    if let Some(run) = slot.as_ref().filter(|run| run.ready() && run.data_dir == home) {
        return jboolean::from(run.controller("DELETE", "/traffic/ledger").is_ok());
    }
    jboolean::from(unsafe { meowz_history_clear_traffic(input(&home)) } == OK)
} }

core_jni! { fn nativeSetTimeZone(_env: JNIEnv, _class: JClass, offset: jint, next: jlong, next_offset: jint) {
    let slot = RUN.lock();
    {
        let mut context = TRAFFIC.lock();
        context.offset = offset;
        context.next = next;
        context.next_offset = next_offset;
    }
    if let Some(run) = slot.as_ref() { apply_context(run); }
} }

core_jni! { fn nativeSetTrafficInterface(mut env: JNIEnv, _class: JClass, label: JString) {
    let Ok(label) = read(&mut env, &label) else { return; };
    let slot = RUN.lock();
    set_label(&label);
    if let Some(run) = slot.as_ref() { apply_context(run); }
} }

core_jni! { fn nativeRecordNetworkChange(mut env: JNIEnv, _class: JClass, warning: jboolean, message: JString, fields: JString) {
    let (Ok(message), Ok(fields)) = (read(&mut env, &message), read(&mut env, &fields)) else { return; };
    let slot = RUN.lock();
    if let Some(run) = slot.as_ref().filter(|run| run.ready()) {
        unsafe { meowz_engine_record_network_change(run.engine, run.network_generation,
            u32::from(warning != JNI_FALSE), input(&message), input(&fields)) };
    }
} }
