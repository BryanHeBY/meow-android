//! A private prepared Country reader owned by one Android DNS generation.
use crate::dns_override::DnsIssue;
use crate::ffi;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Clone)]
pub(crate) struct Snapshot(Arc<Reader>);

impl Snapshot {
    pub(crate) fn as_ptr(&self) -> *const ffi::meowz_fallback_geoip {
        self.0 .0
    }
}

struct Reader(*mut ffi::meowz_fallback_geoip);
// The C ABI permits concurrent validation with one immutable snapshot.
// The last Arc drops it after all Rust borrowers have returned.
unsafe impl Send for Reader {}
unsafe impl Sync for Reader {}

impl Drop for Reader {
    fn drop(&mut self) {
        unsafe { ffi::meowz_fallback_geoip_release(self.0) };
    }
}

const MAX_BYTES: u64 = 128 * 1024 * 1024;

fn read_country(home: &Path) -> anyhow::Result<Snapshot> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(home.join("Country.mmdb"))?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file() && (1..=MAX_BYTES).contains(&metadata.len()),
        "invalid bundled Country database size or type"
    );
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 == metadata.len(),
        "bundled Country database changed while reading"
    );
    let mut handle = std::ptr::null_mut();
    let mut error = ffi::Diagnostic::default();
    let code = error.call(|buffer, capacity, required| unsafe {
        ffi::meowz_fallback_geoip_create(
            ffi::input(&bytes),
            &mut handle,
            buffer,
            capacity,
            required,
        )
    });
    ffi::status(code, "Prepare Country database")?;
    Ok(Snapshot(Arc::new(Reader(handle))))
}

pub(crate) fn prepare() -> Result<Snapshot, DnsIssue> {
    let home = crate::HOME_DIR
        .lock()
        .as_ref()
        .map(PathBuf::from)
        .ok_or(DnsIssue::GeoIpUnavailable)?;
    read_country(&home).map_err(|_| DnsIssue::GeoIpUnavailable)
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ActivationKey {
    pub profile: i64,
    pub mode: crate::dns_override::DnsUpstreams,
    pub policy: crate::nameserver_policy_override::NameserverPolicyOverride,
}

type Entry = (ActivationKey, Snapshot);

struct Transition {
    token: i64,
    candidate: Option<Entry>,
    previous: Option<Entry>,
}

static NEXT_TRANSITION: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);
static TRANSITION: parking_lot::Mutex<Option<Transition>> = parking_lot::Mutex::new(None);

pub(crate) fn begin() -> i64 {
    let token = NEXT_TRANSITION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    *TRANSITION.lock() = Some(Transition {
        token,
        candidate: None,
        previous: None,
    });
    token
}

pub(crate) fn stage(
    token: i64,
    candidate: Option<Entry>,
    previous: Option<Entry>,
) -> Result<(), DnsIssue> {
    let mut pending = TRANSITION.lock();
    let pending = pending
        .as_mut()
        .filter(|current| current.token == token)
        .ok_or(DnsIssue::ProfileChanged)?;
    pending.candidate = candidate;
    pending.previous = previous;
    Ok(())
}

pub(crate) fn discard(token: i64) {
    let mut pending = TRANSITION.lock();
    if pending
        .as_ref()
        .is_some_and(|current| current.token == token)
    {
        *pending = None;
    }
}

pub(crate) fn transition_reader(
    token: i64,
    key: &ActivationKey,
    recovery: bool,
    consume: bool,
) -> Result<Snapshot, DnsIssue> {
    let mut pending = TRANSITION.lock();
    let pending = pending
        .as_mut()
        .filter(|current| current.token == token)
        .ok_or(DnsIssue::ProfileChanged)?;
    let entry = if recovery {
        &mut pending.previous
    } else {
        &mut pending.candidate
    };
    if !entry.as_ref().is_some_and(|(expected, _)| expected == key) {
        // This role can no longer be used after a mismatched attempted
        // activation. The other role still authorizes its exact recovery.
        *entry = None;
        return Err(DnsIssue::ProfileChanged);
    }
    if consume {
        Ok(entry.take().expect("matched pending reader").1)
    } else {
        Ok(entry.as_ref().expect("matched pending reader").1.clone())
    }
}
