//! Independent owner of complete, immutable nftables firewall generations.

use std::{
    collections::BTreeSet,
    ffi::{c_char, c_void, CStr, CString},
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    ptr::NonNull,
    time::Duration,
};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;

use crate::{
    kernel::NetError,
    model::{AttachVmNetworkRequest, SnapshotDigest},
    overlay::{commit_owned_firewall, commit_owned_gate, remove_owned_firewall},
};

pub(crate) const DEFAULT_SOCKET: &str = "/run/cloudverve/network-policy.sock";
const IPC_LIMIT: usize = 64 * 1024 * 1024;
const IPC_TIMEOUT: Duration = Duration::from_secs(5);
const NFT_CTX_OUTPUT_JSON: libc::c_uint = 1 << 4;

#[derive(Deserialize, Serialize)]
pub(crate) struct Candidate {
    pub project: String,
    pub vni: u32,
    pub topology_digest: String,
    pub identity: (u64, SnapshotDigest),
    pub commands: Vec<Value>,
}

/// An absolute Linux boot-clock deadline shared by the agent and owner.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ActivationDeadline(u64);

impl ActivationDeadline {
    pub fn after(remaining: Duration) -> Result<Self, NetError> {
        Self::from_remaining(|| remaining)
    }

    pub fn from_remaining(remaining: impl FnOnce() -> Duration) -> Result<Self, NetError> {
        // Sample the shared clock first so conversion cannot extend the RPC.
        let start = boot_nanos()?;
        let elapsed = u64::try_from(remaining().as_nanos()).map_err(owner_error)?;
        Ok(Self(start.checked_add(elapsed).ok_or_else(|| {
            owner_error("invalid activation deadline")
        })?))
    }

    pub(crate) fn check(self) -> Result<(), NetError> {
        self.check_at(boot_nanos()?)
    }

    fn check_at(self, now: u64) -> Result<(), NetError> {
        if now >= self.0 {
            return Err(NetError::Pending("TAP activation deadline elapsed".into()));
        }
        Ok(())
    }
}

fn boot_nanos() -> Result<u64, NetError> {
    let mut timestamp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the kernel receives a writable timespec for a clock shared by both processes.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut timestamp) } != 0 {
        return Err(owner_error(io::Error::last_os_error()));
    }
    let seconds = u64::try_from(timestamp.tv_sec).map_err(owner_error)?;
    let nanos = u64::try_from(timestamp.tv_nsec).map_err(owner_error)?;
    Ok(seconds.saturating_mul(1_000_000_000).saturating_add(nanos))
}

#[derive(Deserialize, Serialize)]
pub(crate) struct GateActivation {
    pub request: AttachVmNetworkRequest,
    pub ifindex: u32,
    pub deadline: ActivationDeadline,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct GateCandidate {
    pub project: String,
    pub vni: u32,
    pub rules: String,
    pub admissions: BTreeSet<String>,
    pub activation: Option<Box<GateActivation>>,
}

impl GateCandidate {
    fn activation_digest(&self) -> Result<Option<SnapshotDigest>, NetError> {
        self.activation
            .as_ref()
            .map(|_| crate::journal::digest(self))
            .transpose()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct ActivationChallenge {
    request_digest: SnapshotDigest,
    nonce: uuid::Uuid,
}

#[derive(Deserialize, Serialize)]
enum Request {
    Replace(Candidate),
    Gate(GateCandidate),
    Retire { project: String, vni: u32 },
}

#[derive(Deserialize, Serialize)]
enum Reply {
    Complete,
    Recheck(ActivationChallenge),
    Rejected(String),
    Closed(String),
}

pub(crate) enum Transaction {
    Text(String),
    Json(Vec<Value>),
}

pub(crate) struct FirewallOwner(PathBuf);

impl FirewallOwner {
    pub fn new(path: PathBuf) -> Self {
        Self(path)
    }

    pub fn replace(&self, candidate: Candidate) -> Result<(), NetError> {
        self.call(Request::Replace(candidate), None)
    }

    pub fn gate(
        &self,
        candidate: GateCandidate,
        recheck: Option<&dyn Fn() -> Result<(), NetError>>,
    ) -> Result<(), NetError> {
        self.call(Request::Gate(candidate), recheck)
    }

    pub fn retire(&self, project: &str, vni: u32) -> Result<(), NetError> {
        self.call(
            Request::Retire {
                project: project.into(),
                vni,
            },
            None,
        )
    }

    fn call(
        &self,
        request: Request,
        recheck: Option<&dyn Fn() -> Result<(), NetError>>,
    ) -> Result<(), NetError> {
        private_directory(&self.0).map_err(owner_error)?;
        let socket = fs::symlink_metadata(&self.0).map_err(owner_error)?;
        if !socket.file_type().is_socket()
            || socket.mode() & 0o077 != 0
            || socket.uid() != effective_uid()
        {
            return Err(owner_error("untrusted owner socket"));
        }
        let mut stream = UnixStream::connect(&self.0).map_err(owner_error)?;
        set_timeouts(&stream).map_err(owner_error)?;
        let queued = match &request {
            Request::Gate(gate) => gate.activation_digest()?.zip(
                gate.activation
                    .as_ref()
                    .map(|activation| activation.deadline),
            ),
            _ => None,
        };
        write_frame(&mut stream, &request).map_err(owner_error)?;
        let mut reply = read_frame(&mut stream).map_err(owner_error)?;
        if let Reply::Recheck(challenge) = reply {
            let (expected, deadline) =
                queued.ok_or_else(|| owner_error("unexpected TAP authorization challenge"))?;
            if challenge.request_digest != expected {
                return Err(owner_error(
                    "TAP authorization challenge does not match the queued request",
                ));
            }
            deadline.check()?;
            recheck.ok_or_else(|| owner_error("live TAP authorization is unavailable"))?()?;
            deadline.check()?;
            write_frame(&mut stream, &challenge).map_err(owner_error)?;
            reply = read_frame(&mut stream).map_err(owner_error)?;
        }
        match reply {
            Reply::Complete => Ok(()),
            Reply::Recheck(_) => Err(owner_error("repeated TAP authorization challenge")),
            Reply::Rejected(error) => Err(owner_error(error)),
            Reply::Closed(error) => Err(NetError::Quarantined(error)),
        }
    }
}

/// Run the firewall owner in the compute network namespace under the same
/// trusted service UID as the host writer. Keep this process alive across
/// command-agent restarts. The kernel removes the owned project tables on owner loss.
pub fn serve(path: &Path) -> Result<(), NetError> {
    private_directory(path).map_err(owner_error)?;
    let mut lock_path = path.as_os_str().to_owned();
    lock_path.push(".lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(PathBuf::from(lock_path))
        .map_err(owner_error)?;
    lock.try_lock().map_err(owner_error)?;

    match fs::symlink_metadata(path) {
        Ok(existing) if existing.file_type().is_socket() && existing.uid() == effective_uid() => {
            fs::remove_file(path).map_err(owner_error)?;
        }
        Ok(_) => return Err(owner_error("owner socket path is occupied")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(owner_error(error)),
    }
    let nft = NftContext::open()?;
    let listener = UnixListener::bind(path).map_err(owner_error)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(owner_error)?;
    for stream in listener.incoming() {
        let mut stream = stream.map_err(owner_error)?;
        if set_timeouts(&stream).is_err() {
            continue;
        }
        if let Ok(request) = read_frame(&mut stream) {
            let transact = |commands| nft.commit(commands);
            let result = match request {
                Request::Replace(candidate) => commit_owned_firewall(candidate, transact),
                Request::Gate(gate) => commit_owned_gate(&gate, |commands, activation| {
                    if let Some(deadline) = activation {
                        let challenge = ActivationChallenge {
                            request_digest: gate
                                .activation_digest()?
                                .ok_or_else(|| owner_error("missing queued admission"))?,
                            nonce: uuid::Uuid::new_v4(),
                        };
                        check_admission_at_commit(
                            deadline,
                            challenge,
                            || {
                                write_frame(&mut stream, &Reply::Recheck(challenge))
                                    .map_err(owner_error)?;
                                read_frame(&mut stream).map_err(owner_error)
                            },
                            boot_nanos,
                        )?;
                    }
                    nft.commit_before(commands, activation)
                }),
                Request::Retire { project, vni } => remove_owned_firewall(&project, vni, transact),
            };
            let reply = match result {
                Ok(()) => Reply::Complete,
                Err(NetError::Quarantined(error)) => Reply::Closed(error),
                Err(error) => Reply::Rejected(error.to_string()),
            };
            // The transaction owns its result even when its caller disconnects.
            let _ = write_frame(&mut stream, &reply);
        }
    }
    Ok(())
}

fn check_admission_at_commit(
    deadline: ActivationDeadline,
    challenge: ActivationChallenge,
    confirm: impl FnOnce() -> Result<ActivationChallenge, NetError>,
    now: impl Fn() -> Result<u64, NetError>,
) -> Result<(), NetError> {
    deadline.check_at(now()?)?;
    if confirm()? != challenge {
        return Err(owner_error(
            "controller confirmation differs from the queued admission",
        ));
    }
    deadline.check_at(now()?)
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid has no pointer arguments or preconditions.
    unsafe { libc::geteuid() }
}

fn private_directory(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|_| path.is_absolute())
        .ok_or_else(|| io::Error::other("owner socket requires an absolute path"))?;
    let directory = fs::metadata(parent)?;
    if !directory.is_dir() || directory.mode() & 0o077 != 0 || directory.uid() != effective_uid() {
        return Err(io::Error::other(
            "owner socket directory must be private to the service UID",
        ));
    }
    Ok(())
}

fn set_timeouts(stream: &UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(IPC_TIMEOUT))?;
    stream.set_write_timeout(Some(IPC_TIMEOUT))
}

fn read_frame<T: DeserializeOwned>(stream: &mut UnixStream) -> io::Result<T> {
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length > IPC_LIMIT {
        return Err(io::Error::other("owner frame exceeds its size limit"));
    }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}

fn write_frame(stream: &mut UnixStream, value: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    if bytes.len() > IPC_LIMIT {
        return Err(io::Error::other("owner frame exceeds its size limit"));
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)
}

fn owner_error(error: impl std::fmt::Display) -> NetError {
    NetError::Kernel(format!("firewall owner: {error}"))
}

type New = unsafe extern "C" fn(u32) -> *mut c_void;
type Free = unsafe extern "C" fn(*mut c_void);
type BufferError = unsafe extern "C" fn(*mut c_void) -> libc::c_int;
type ErrorBuffer = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type OutputFlags = unsafe extern "C" fn(*mut c_void, libc::c_uint);
type Run = unsafe extern "C" fn(*mut c_void, *const c_char) -> libc::c_int;

struct Library(NonNull<c_void>);

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: the handle came from dlopen and no context uses it after drop.
        unsafe { libc::dlclose(self.0.as_ptr()) };
    }
}

/// One libnftables context keeps one kernel netlink port ID across batches.
struct NftContext {
    handle: NonNull<c_void>,
    free: Free,
    run: Run,
    error_buffer: ErrorBuffer,
    output_flags: OutputFlags,
    _library: Library,
}

impl NftContext {
    fn open() -> Result<Self, NetError> {
        // SAFETY: the dynamic library ABI is a fixed SONAME and the symbols are
        // resolved with the corresponding libnftables C signatures.
        unsafe {
            let library = Library(
                NonNull::new(libc::dlopen(
                    c"libnftables.so.1".as_ptr(),
                    libc::RTLD_NOW | libc::RTLD_LOCAL,
                ))
                .ok_or_else(|| owner_error("libnftables.so.1 unavailable"))?,
            );
            macro_rules! symbol {
                ($name:literal, $signature:ty) => {{
                    let address = libc::dlsym(library.0.as_ptr(), $name.as_ptr());
                    if address.is_null() {
                        return Err(owner_error("libnftables symbol unavailable"));
                    }
                    std::mem::transmute::<*mut c_void, $signature>(address)
                }};
            }
            let new = symbol!(c"nft_ctx_new", New);
            let free = symbol!(c"nft_ctx_free", Free);
            let run = symbol!(c"nft_run_cmd_from_buffer", Run);
            let buffer_error = symbol!(c"nft_ctx_buffer_error", BufferError);
            let error_buffer = symbol!(c"nft_ctx_get_error_buffer", ErrorBuffer);
            let output_flags = symbol!(c"nft_ctx_output_set_flags", OutputFlags);
            let handle = NonNull::new(new(0))
                .ok_or_else(|| owner_error("cannot open libnftables context"))?;
            let context = Self {
                handle,
                free,
                run,
                error_buffer,
                output_flags,
                _library: library,
            };
            if buffer_error(handle.as_ptr()) != 0 {
                return Err(owner_error("cannot capture libnftables errors"));
            }
            Ok(context)
        }
    }

    fn commit(&self, transaction: Transaction) -> Result<(), NetError> {
        self.commit_before(transaction, None)
    }

    fn commit_before(
        &self,
        transaction: Transaction,
        deadline: Option<ActivationDeadline>,
    ) -> Result<(), NetError> {
        let (script, flags) = match transaction {
            Transaction::Text(script) => (script.into_bytes(), 0),
            Transaction::Json(commands) => (
                serde_json::to_vec(&serde_json::json!({"nftables": commands}))
                    .map_err(owner_error)?,
                NFT_CTX_OUTPUT_JSON,
            ),
        };
        let script = CString::new(script).map_err(owner_error)?;
        // SAFETY: the context is alive and used sequentially by the owner loop.
        // The C string remains alive for the call and the error buffer is copied.
        unsafe {
            // Older libnftables also uses this flag to select the input parser.
            (self.output_flags)(self.handle.as_ptr(), flags);
            if let Some(deadline) = deadline {
                deadline.check()?;
            }
            let status = (self.run)(self.handle.as_ptr(), script.as_ptr());
            let error = (self.error_buffer)(self.handle.as_ptr());
            if status != 0 {
                let error = if error.is_null() {
                    "nftables transaction rejected".into()
                } else {
                    CStr::from_ptr(error).to_string_lossy().into_owned()
                };
                return Err(owner_error(error.trim()));
            }
        }
        Ok(())
    }
}

impl Drop for NftContext {
    fn drop(&mut self) {
        // SAFETY: the live context was allocated by nft_ctx_new. The library
        // remains loaded until after this destructor returns.
        unsafe { (self.free)(self.handle.as_ptr()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn queued_activation_checks_exact_live_confirmation_and_deadline() {
        let deadline = ActivationDeadline(10);
        let exact = ActivationChallenge {
            request_digest: [1; 32],
            nonce: uuid::Uuid::from_u128(1),
        };
        let now = Cell::new(10);
        let clock = || Ok(now.get());
        assert!(matches!(
            check_admission_at_commit(
                deadline,
                exact,
                || panic!("expired queue entry contacted the controller"),
                clock
            ),
            Err(NetError::Pending(_))
        ));

        now.set(9);
        let revoked = || {
            Err(NetError::Stale(
                "controller revoked admission while queued".into(),
            ))
        };
        assert!(matches!(
            check_admission_at_commit(deadline, exact, revoked, clock),
            Err(NetError::Stale(_))
        ));
        let other_request = ActivationChallenge {
            request_digest: [2; 32],
            ..exact
        };
        assert!(check_admission_at_commit(deadline, exact, || Ok(other_request), clock).is_err());
        let old_reply = ActivationChallenge {
            nonce: uuid::Uuid::from_u128(2),
            ..exact
        };
        assert!(check_admission_at_commit(deadline, exact, || Ok(old_reply), clock).is_err());
        assert!(check_admission_at_commit(deadline, exact, || Ok(exact), clock).is_ok());

        let delayed = || {
            now.set(10);
            Ok(exact)
        };
        assert!(matches!(
            check_admission_at_commit(deadline, exact, delayed, clock),
            Err(NetError::Pending(_))
        ));
    }
}
