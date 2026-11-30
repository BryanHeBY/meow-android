//! Bridge between meow-rs `meow_common::SocketProtector` and Android's
//! `VpnService.protect(int fd)`. Every outbound socket meow-rs opens —
//! proxy adapters and the DNS resolver's default `SocketFactory` — fires
//! this hook before `connect()` / `bind()`, so the SYN / first UDP packet
//! already bypasses the tunnel.
//!
//! The `SocketProtector` trait and registry only exist on Android in
//! upstream meow-common; this module compiles to no-op stubs elsewhere
//! so the cdylib still type-checks against the host target.

#[cfg(target_os = "android")]
mod inner {
    use jni::objects::GlobalRef;
    use jni::JavaVM;
    use meow_common::SocketProtector;
    use std::os::fd::RawFd;
    use std::sync::Arc;

    static DIRECT: parking_lot::RwLock<Option<Arc<VpnSocketProtector>>> =
        parking_lot::RwLock::new(None);

    pub(super) fn direct(fd: RawFd) -> std::io::Result<()> {
        let error = || {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Android refused direct VPN egress",
            )
        };
        let service = DIRECT.read().clone().ok_or_else(error)?;
        let mut env = service.jvm.attach_current_thread().map_err(|_| error())?;
        let ok = env
            .call_method(
                &service.service,
                "protectDirectSocket",
                "(I)Z",
                &[jni::objects::JValue::Int(fd)],
            )
            .and_then(|v| v.z());
        match ok {
            Ok(true) => Ok(()),
            Ok(false) => Err(error()),
            Err(_) => {
                let _ = env.exception_clear();
                Err(error())
            }
        }
    }

    #[cfg(feature = "zerotier")]
    pub(super) fn direct_dns(
        payload: &[u8],
    ) -> Option<(Vec<u8>, crate::tun_egress::direct_dns::Ticket)> {
        use jni::objects::{JByteArray, JValue};
        let service = DIRECT.read().clone()?;
        let (revision, ticket) = service.direct_dns_path.capture(&service.direct_dns_epoch)?;
        let revision = i64::try_from(revision).ok()?;
        let mut env = service.jvm.attach_current_thread().ok()?;
        let query = env.byte_array_from_slice(payload).ok()?;
        let result = env
            .call_method(
                &service.service,
                "resolveDirectDns",
                "([BJ)[B",
                &[JValue::Object(query.as_ref()), JValue::Long(revision)],
            )
            .and_then(|v| v.l());
        match result {
            Ok(value) if !value.is_null() && ticket.is_current() => env
                .convert_byte_array(JByteArray::from(value))
                .ok()
                .map(|bytes| (bytes, ticket)),
            Ok(_) => None,
            Err(_) => {
                let _ = env.exception_clear();
                None
            }
        }
    }

    /// `SocketProtector` impl that calls `VpnService.protect(int)` over JNI.
    pub(super) struct VpnSocketProtector {
        jvm: JavaVM,
        service: GlobalRef,
        #[cfg(feature = "zerotier")]
        direct_dns_epoch: Arc<crate::tun_egress::direct_dns::Epoch>,
        #[cfg(feature = "zerotier")]
        direct_dns_path: Arc<crate::tun_egress::direct_dns::RunPath>,
    }

    impl VpnSocketProtector {
        fn new(
            env: &jni::JNIEnv,
            service: &jni::objects::JObject,
            #[cfg(feature = "zerotier")] direct_dns_path: Arc<
                crate::tun_egress::direct_dns::RunPath,
            >,
        ) -> jni::errors::Result<Self> {
            Ok(Self {
                jvm: env.get_java_vm()?,
                service: env.new_global_ref(service)?,
                #[cfg(feature = "zerotier")]
                direct_dns_epoch: Arc::default(),
                #[cfg(feature = "zerotier")]
                direct_dns_path,
            })
        }
    }

    impl SocketProtector for VpnSocketProtector {
        fn protect(&self, fd: RawFd) -> std::io::Result<()> {
            let mut env = self.jvm.attach_current_thread().map_err(|e| {
                std::io::Error::other(format!("VpnService.protect: JNI attach failed: {e}"))
            })?;
            let ok = env
                .call_method(
                    &self.service,
                    "protect",
                    "(I)Z",
                    &[jni::objects::JValue::Int(fd)],
                )
                .and_then(|v| v.z())
                .map_err(|e| {
                    std::io::Error::other(format!("VpnService.protect({fd}) JNI call failed: {e}"))
                })?;
            if ok {
                Ok(())
            } else {
                Err(std::io::Error::other(format!(
                    "VpnService.protect({fd}) returned false"
                )))
            }
        }
    }

    pub(super) fn install(
        env: &jni::JNIEnv,
        service: &jni::objects::JObject,
        #[cfg(feature = "zerotier")] direct_dns_path: Arc<crate::tun_egress::direct_dns::RunPath>,
    ) -> Result<(), String> {
        let protector = Arc::new(
            VpnSocketProtector::new(
                env,
                service,
                #[cfg(feature = "zerotier")]
                direct_dns_path,
            )
            .map_err(|error| error.to_string())?,
        );
        {
            let mut current = DIRECT.write();
            #[cfg(feature = "zerotier")]
            {
                if !protector
                    .direct_dns_path
                    .attach(&protector.direct_dns_epoch)
                {
                    return Err("direct DNS run has already retired".into());
                }
                if let Some(previous) = current.as_ref() {
                    previous.direct_dns_path.detach(&previous.direct_dns_epoch);
                }
            }
            *current = Some(protector.clone());
        }
        meow_common::set_socket_protector(protector);
        crate::logging::bridge_log("protect: SocketProtector installed");
        Ok(())
    }

    #[cfg(feature = "zerotier")]
    pub(super) fn detach_direct_dns() {
        if let Some(current) = DIRECT.read().as_ref() {
            current.direct_dns_path.detach(&current.direct_dns_epoch);
        }
    }

    pub(super) fn clear() {
        {
            let mut current = DIRECT.write();
            #[cfg(feature = "zerotier")]
            if let Some(previous) = current.as_ref() {
                previous.direct_dns_path.detach(&previous.direct_dns_epoch);
            }
            *current = None;
        }
        meow_common::clear_socket_protector();
        crate::logging::bridge_log("protect: SocketProtector cleared");
    }
}

#[cfg(not(target_os = "android"))]
mod inner {
    pub(super) fn clear() {}
}

/// Install the global protector. Called from `nativeStartTun2Socks` with the
/// live `VpnService` reference; safe to call again across VPN restarts.
#[cfg(target_os = "android")]
pub fn install(
    env: &jni::JNIEnv,
    service: &jni::objects::JObject,
    #[cfg(feature = "zerotier")] direct_dns_path: std::sync::Arc<
        crate::tun_egress::direct_dns::RunPath,
    >,
) -> Result<(), String> {
    inner::install(
        env,
        service,
        #[cfg(feature = "zerotier")]
        direct_dns_path,
    )
}

#[cfg(all(target_os = "android", feature = "zerotier"))]
pub(crate) fn detach_direct_dns() {
    inner::detach_direct_dns();
}

/// Remove the protector on VPN tear-down.
pub fn clear() {
    inner::clear();
}

#[cfg(target_os = "android")]
pub fn direct(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    inner::direct(fd)
}

#[cfg(all(target_os = "android", feature = "zerotier"))]
pub fn direct_dns(payload: &[u8]) -> Option<(Vec<u8>, crate::tun_egress::direct_dns::Ticket)> {
    inner::direct_dns(payload)
}
