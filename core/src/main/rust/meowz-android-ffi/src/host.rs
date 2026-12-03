use crate::ffi::*;
use jni::{
    objects::{GlobalRef, JByteArray, JObject, JObjectArray, JValue},
    JNIEnv, JavaVM,
};
use std::{
    ffi::c_void,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::sync::Semaphore;

pub(crate) struct Host {
    jvm: JavaVM,
    service: GlobalRef,
    dns_workers: Arc<Semaphore>,
}

impl Host {
    pub fn new(env: &JNIEnv, service: &JObject) -> jni::errors::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            jvm: env.get_java_vm()?,
            service: env.new_global_ref(service)?,
            dns_workers: Arc::new(Semaphore::new(32)),
        }))
    }

    pub fn install_owner_lookup(&self) {
        if !self.service.as_obj().is_null() {
            if let Ok(mut env) = self.jvm.attach_current_thread() {
                crate::owner::install(&mut env, self.service.as_obj());
            }
        }
    }

    pub fn context(this: &Arc<Self>) -> *mut c_void {
        Arc::as_ptr(this).cast_mut().cast()
    }

    fn service_call<T>(
        &self,
        action: impl FnOnce(&mut JNIEnv, &JObject) -> jni::errors::Result<T>,
    ) -> Option<T> {
        let mut env = self.jvm.attach_current_thread().ok()?;
        if self.service.as_obj().is_null() {
            return None;
        }
        let result = env.with_local_frame(32, |env| action(env, self.service.as_obj()));
        if result.is_err() {
            let _ = env.exception_clear();
        }
        result.ok()
    }

    pub fn protect_socket(&self, fd: i32, direct: bool) -> bool {
        if self.service.as_obj().is_null() {
            return !direct;
        }
        self.service_call(|env, service| {
            let method = if direct {
                "protectDirectSocket"
            } else {
                "protect"
            };
            env.call_method(service, method, "(I)Z", &[JValue::Int(fd)])?
                .z()
        })
        .unwrap_or(false)
    }

    pub fn tun_exit(&self, attachment: i64, code: meowz_status) {
        self.service_call(|env, service| {
            env.call_method(
                service,
                "recordUnexpectedTunExit",
                "(JI)V",
                &[JValue::Long(attachment), JValue::Int(code)],
            )?
            .v()
        });
    }

    pub fn raw_dns(&self, query: &[u8], revision: u64, direct: bool) -> Option<Vec<u8>> {
        self.service_call(|env, service| {
            let query = env.byte_array_from_slice(query)?;
            let answer = env
                .call_method(
                    service,
                    if direct {
                        "resolveDirectDns"
                    } else {
                        "resolveCoreDns"
                    },
                    "([BJ)[B",
                    &[
                        JValue::Object(query.as_ref()),
                        JValue::Long(revision as i64),
                    ],
                )?
                .l()?;
            if answer.is_null() {
                return Ok(None);
            }
            Ok(Some(env.convert_byte_array(JByteArray::from(answer))?))
        })
        .flatten()
    }

    fn resolve_hostname(&self, name: &str, generation: u64) -> Option<Vec<meowz_endpoint>> {
        self.service_call(|env, service| {
            let name = env.new_string(name)?;
            let addresses = env
                .call_method(
                    service,
                    "resolveCoreHostname",
                    "(Ljava/lang/String;J)[[B",
                    &[
                        JValue::Object(name.as_ref()),
                        JValue::Long(generation as i64),
                    ],
                )?
                .l()?;
            if addresses.is_null() {
                return Ok(Vec::new());
            }
            let addresses = JObjectArray::from(addresses);
            let count = env.get_array_length(&addresses)?.min(16);
            let mut endpoints = Vec::with_capacity(count as usize);
            for index in 0..count {
                let item = env.get_object_array_element(&addresses, index)?;
                let bytes = env.convert_byte_array(JByteArray::from(item))?;
                let family = match bytes.len() {
                    4 => 4,
                    16 => 6,
                    _ => continue,
                };
                let mut endpoint = meowz_endpoint {
                    family,
                    ..Default::default()
                };
                endpoint.address[..bytes.len()].copy_from_slice(&bytes);
                endpoints.push(endpoint);
            }
            Ok(endpoints)
        })
    }
}

pub(crate) unsafe extern "C" fn protect(context: *mut c_void, fd: i32) -> i32 {
    let host = unsafe { &*context.cast::<Host>() };
    i32::from(host.protect_socket(fd, false))
}

pub(crate) unsafe fn clone_context(context: *mut c_void) -> Arc<Host> {
    let host = context.cast::<Host>();
    // MeowZ can call these callbacks while the corresponding Run owns the Arc.
    unsafe {
        Arc::increment_strong_count(host);
        Arc::from_raw(host)
    }
}

struct HostnameRequest(*mut meowz_dns_request);
struct RawRequest(*mut meowz_dns_wire_request);
// Accepted tokens are independently owned and may be completed after stop.
unsafe impl Send for HostnameRequest {}
unsafe impl Send for RawRequest {}

impl HostnameRequest {
    fn complete(self, addresses: &[meowz_endpoint]) {
        unsafe {
            meowz_dns_complete(
                self.0,
                i32::from(addresses.is_empty()),
                addresses.as_ptr(),
                addresses.len(),
            );
            meowz_dns_request_release(self.0);
        }
    }
}

impl RawRequest {
    fn complete(self, answer: Option<Vec<u8>>) {
        let code = i32::from(answer.is_none());
        let answer = answer.unwrap_or_default();
        unsafe {
            meowz_dns_wire_complete(self.0, code, input(&answer));
            meowz_dns_wire_request_release(self.0);
        }
    }
}

pub(crate) unsafe extern "C" fn start_hostname(
    context: *mut c_void,
    _id: u64,
    generation: u64,
    name: meowz_bytes,
    request: *mut meowz_dns_request,
) -> i32 {
    let host = unsafe { clone_context(context) };
    let Ok(permit) = host.dns_workers.clone().try_acquire_owned() else {
        return 0;
    };
    let name = unsafe { std::slice::from_raw_parts(name.data, name.len) };
    let Ok(name) = std::str::from_utf8(name).map(str::to_owned) else {
        return 0;
    };
    let request = HostnameRequest(request);
    crate::runtime().spawn_blocking(move || {
        let _permit = permit;
        request.complete(&host.resolve_hostname(&name, generation).unwrap_or_default());
    });
    1
}

pub(crate) unsafe extern "C" fn start_raw_dns(
    context: *mut c_void,
    _id: u64,
    generation: u64,
    query: meowz_bytes,
    request: *mut meowz_dns_wire_request,
) -> i32 {
    let host = unsafe { clone_context(context) };
    let Ok(permit) = host.dns_workers.clone().try_acquire_owned() else {
        return 0;
    };
    let query = unsafe { std::slice::from_raw_parts(query.data, query.len) }.to_vec();
    let request = RawRequest(request);
    crate::runtime().spawn_blocking(move || {
        let _permit = permit;
        request.complete(host.raw_dns(&query, generation, false));
    });
    1
}

fn addr(endpoint: &meowz_endpoint) -> Option<SocketAddr> {
    let ip = match endpoint.family {
        4 => IpAddr::from(<[u8; 4]>::try_from(&endpoint.address[..4]).ok()?),
        6 => IpAddr::from(endpoint.address),
        _ => return None,
    };
    Some(SocketAddr::new(ip, endpoint.port))
}

pub(crate) unsafe extern "C" fn owner(
    _context: *mut c_void,
    protocol: u32,
    source: *const meowz_endpoint,
    destination: *const meowz_endpoint,
    result: *mut meowz_connection_owner_v1,
    output: *mut u8,
    capacity: usize,
) -> i32 {
    let (Some(source), Some(destination)) = (unsafe { (addr(&*source), addr(&*destination)) })
    else {
        return 0;
    };
    let Some(owner) = crate::owner::lookup_sync(protocol as i32, source, destination) else {
        return 0;
    };
    let name = owner.package.as_deref().unwrap_or("").as_bytes();
    unsafe {
        (*result).uid = owner.uid;
        if name.len() <= capacity && !name.is_empty() {
            std::ptr::copy_nonoverlapping(name.as_ptr(), output, name.len());
            (*result).name_len = name.len() as u32;
        }
    }
    1
}

#[cfg(feature = "zerotier")]
pub(crate) unsafe extern "C" fn owner_packages(
    _context: *mut c_void,
    protocol: u32,
    source: *const meowz_endpoint,
    destination: *const meowz_endpoint,
    output: *mut u8,
    capacity: usize,
) -> usize {
    let (Some(source), Some(destination)) = (unsafe { (addr(&*source), addr(&*destination)) })
    else {
        return 0;
    };
    let packages = crate::owner::overlay_packages_sync(protocol as i32, source, destination);
    let size = packages.iter().map(|package| package.len() + 1).sum();
    if size > capacity || size == 0 {
        return 0;
    }
    let mut cursor = 0;
    for package in packages {
        unsafe {
            std::ptr::copy_nonoverlapping(package.as_ptr(), output.add(cursor), package.len());
            cursor += package.len();
            *output.add(cursor) = 0;
            cursor += 1;
        }
    }
    size
}
