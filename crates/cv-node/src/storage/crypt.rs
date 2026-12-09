//! LUKS2 formatting, ownership checks, and unlocked mappings.

use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use cv_storage::{fabric::CryptVolume, model::DiskUid};
use serde::{Deserialize, Serialize};
use tonic::Status;
use uuid::Uuid;

use super::{bounded_command, check_exit, host_command, host_path, load_json, persist_json};

pub struct Crypt {
    state_dir: PathBuf,
}

#[derive(Deserialize, Serialize)]
struct FormatRecord {
    volume: CryptVolume,
    quarantined: bool,
}

#[allow(clippy::result_large_err)]
impl Crypt {
    /// The agent owns and serializes access to this state directory.
    pub fn new(state_dir: PathBuf) -> Self {
        Self { state_dir }
    }

    fn record(&self, uid: DiskUid) -> PathBuf {
        self.state_dir.join(format!("luks-{uid}.json"))
    }

    pub fn formatted(
        &self,
        uid: DiskUid,
        volume: &CryptVolume,
        key: &[u8; 32],
    ) -> Result<bool, Status> {
        self.formatted_on(uid, volume, &volume.device, key)
    }

    fn formatted_on(
        &self,
        uid: DiskUid,
        volume: &CryptVolume,
        device: &Path,
        key: &[u8; 32],
    ) -> Result<bool, Status> {
        let path = self.record(uid);
        let Some(mut record) = load_json::<FormatRecord>(&path)? else {
            return Ok(false);
        };
        if record.quarantined {
            return Err(quarantined());
        }
        if record.volume != *volume {
            return Err(Status::failed_precondition(
                "unexpected storage format intent",
            ));
        }
        match header(device)? {
            Header::Blank => Ok(false),
            Header::Luks2 => {
                match verify_key(device, volume.luks_uuid, key) {
                    Ok(true) => return Ok(true),
                    Ok(false) => {}
                    Err(error) if error.code() == tonic::Code::FailedPrecondition => {}
                    Err(error) => return Err(error),
                }
                record.quarantined = true;
                persist_json(&path, &record)?;
                Err(quarantined())
            }
            Header::Other => {
                record.quarantined = true;
                persist_json(&path, &record)?;
                Err(quarantined())
            }
        }
    }

    pub fn format(&self, uid: DiskUid, volume: &CryptVolume, key: &[u8; 32]) -> Result<(), Status> {
        self.format_on(uid, volume, &volume.device, key)
    }

    pub(super) fn format_on(
        &self,
        uid: DiskUid,
        volume: &CryptVolume,
        device: &Path,
        key: &[u8; 32],
    ) -> Result<(), Status> {
        let path = self.record(uid);
        if load_json::<FormatRecord>(&path)?.is_none() {
            if volume.luks_uuid.is_nil() {
                return Err(Status::invalid_argument("invalid LUKS UUID"));
            }
            let quarantined = !matches!(header(device)?, Header::Blank);
            persist_json(
                &path,
                &FormatRecord {
                    volume: volume.clone(),
                    quarantined,
                },
            )?;
        }
        if !self.formatted_on(uid, volume, device, key)? {
            key_command(
                Command::new("cryptsetup")
                    .args([
                        "luksFormat",
                        "--type",
                        "luks2",
                        "--batch-mode",
                        "--uuid",
                        &volume.luks_uuid.to_string(),
                        "--key-file",
                        "-",
                        "--keyfile-size",
                        "32",
                    ])
                    .arg(device),
                key,
            )?;
        }
        if !self.formatted_on(uid, volume, device, key)? {
            return Err(Status::failed_precondition("LUKS2 format is unverified"));
        }
        Ok(())
    }

    pub fn open(
        uid: DiskUid,
        device: &Path,
        uuid: Uuid,
        key: &[u8; 32],
    ) -> Result<PathBuf, Status> {
        if !matches!(header(device)?, Header::Luks2) || !matches_uuid(device, uuid)? {
            return Err(quarantined());
        }
        if let Some((path, _)) = Self::inspect(uid, device, uuid)? {
            if !test_passphrase(device, key)? {
                return Err(quarantined());
            }
            return Ok(path);
        }
        let name = Self::name(uid);
        key_command(
            Command::new("cryptsetup")
                .args([
                    "open",
                    "--type",
                    "luks2",
                    "--key-file",
                    "-",
                    "--keyfile-size",
                    "32",
                ])
                .arg(device)
                .arg(&name),
            key,
        )?;
        Self::inspect(uid, device, uuid)?
            .map(|(path, _)| path)
            .ok_or_else(|| Status::failed_precondition("LUKS mapping is unverified"))
    }

    pub(super) fn data_offset(device: &Path, uuid: Uuid) -> Result<u64, Status> {
        if !matches_uuid(device, uuid)? {
            return Err(quarantined());
        }
        let output = host_command(
            Command::new("cryptsetup")
                .args(["luksDump", "--dump-json-metadata"])
                .arg(device),
            "could not verify LUKS payload extent",
        )?;
        let metadata: serde_json::Value =
            serde_json::from_slice(&output.stdout).map_err(|_| quarantined())?;
        let segments = metadata["segments"]
            .as_object()
            .filter(|segments| segments.len() == 1)
            .ok_or_else(quarantined)?;
        let segment = segments.get("0").ok_or_else(quarantined)?;
        if segment["type"] != "crypt" || segment["size"] != "dynamic" {
            return Err(quarantined());
        }
        segment["offset"]
            .as_str()
            .and_then(|offset| offset.parse::<u64>().ok())
            .filter(|offset| *offset != 0 && offset.is_multiple_of(4096))
            .ok_or_else(quarantined)
    }

    pub(super) fn open_copy(
        uid: DiskUid,
        device: &Path,
        uuid: Uuid,
        key: &[u8; 32],
        readonly: bool,
    ) -> Result<PathBuf, Status> {
        if let Some((path, _)) = Self::inspect(uid, device, uuid)? {
            return Ok(path);
        }
        if !matches_uuid(device, uuid)? {
            return Err(quarantined());
        }
        let name = Self::name(uid);
        let mut command = Command::new("cryptsetup");
        command.args([
            "open",
            "--type",
            "luks2",
            "--key-file",
            "-",
            "--keyfile-size",
            "32",
        ]);
        if readonly {
            command.arg("--readonly");
        }
        key_command(command.arg(device).arg(name), key)?;
        Self::inspect(uid, device, uuid)?
            .map(|(path, _)| path)
            .ok_or_else(missing)
    }

    pub(super) fn close_source(uid: DiskUid, device: &Path) -> Result<(), Status> {
        let name = Self::name(uid);
        let path = PathBuf::from("/dev/mapper").join(&name);
        if fs::symlink_metadata(&path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound) {
            return Ok(());
        }
        let uuid = read_luks_uuid(device)?;
        if Self::inspect(uid, device, uuid)?.is_none() {
            return Err(missing());
        }
        Self::close(uid, uuid)
    }

    pub(super) fn verify_released_key(
        device: &Path,
        uuid: Uuid,
        key: &[u8; 32],
    ) -> Result<(), Status> {
        if !verify_key(device, uuid, key)? {
            return Err(quarantined());
        }
        Ok(())
    }

    pub(super) fn name(uid: DiskUid) -> String {
        format!("cv-crypt-{}", uid.simple())
    }

    pub fn inspect(
        uid: DiskUid,
        device: &Path,
        uuid: Uuid,
    ) -> Result<Option<(PathBuf, u64)>, Status> {
        let Some((path, sys)) = Self::mapping(uid, uuid)? else {
            return Ok(None);
        };
        let underlying = block_number(device)?;
        let mut members = fs::read_dir(sys.join("slaves")).map_err(|_| missing())?;
        let slave = members.next().and_then(Result::ok).ok_or_else(missing)?;
        if members.next().is_some()
            || fs::read_to_string(slave.path().join("dev"))
                .map_err(|_| missing())?
                .trim()
                != underlying
        {
            return Err(missing());
        }
        let bytes = block_bytes(&path)?;
        Ok(Some((path, bytes)))
    }

    fn mapping(uid: DiskUid, uuid: Uuid) -> Result<Option<(PathBuf, PathBuf)>, Status> {
        let name = Self::name(uid);
        let path = host_path("/dev/mapper").join(&name);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(missing()),
            Ok(_) => {}
        }
        let sys = host_path("/sys/dev/block").join(block_number(&path)?);
        let expected = format!("CRYPT-LUKS2-{}-{name}", uuid.simple());
        if fs::read_to_string(sys.join("dm/uuid"))
            .map_err(|_| missing())?
            .trim()
            != expected
        {
            return Err(missing());
        }
        Ok(Some((path, sys)))
    }

    pub fn absent(uid: DiskUid, uuid: Uuid) -> Result<bool, Status> {
        Ok(Self::mapping(uid, uuid)?.is_none())
    }

    pub fn close(uid: DiskUid, uuid: Uuid) -> Result<(), Status> {
        if Self::mapping(uid, uuid)?.is_some() {
            host_command(
                Command::new("cryptsetup").args(["close", &Self::name(uid)]),
                "could not close LUKS mapping",
            )?;
        }
        Ok(())
    }

    pub fn grow(uid: DiskUid, device: &Path, uuid: Uuid, bytes: u64) -> Result<(), Status> {
        let (_, current) = Self::inspect(uid, device, uuid)?.ok_or_else(missing)?;
        if current > bytes || !bytes.is_multiple_of(512) {
            return Err(Status::failed_precondition("invalid LUKS growth"));
        }
        if current < bytes {
            host_command(
                Command::new("cryptsetup").args([
                    "resize",
                    "--size",
                    &(bytes / 512).to_string(),
                    &Self::name(uid),
                ]),
                "could not grow LUKS mapping",
            )?;
        }
        Ok(())
    }
}

enum Header {
    Blank,
    Luks2,
    Other,
}

#[allow(clippy::result_large_err)]
fn header(device: &Path) -> Result<Header, Status> {
    let bytes = block_bytes(device)?;
    // LUKS2 permits secondary metadata headers at several aligned offsets.
    // A new, zeroed extent must be blank throughout the first metadata region.
    let mut prefix = vec![0; bytes.min(16 * 1024 * 1024) as usize];
    File::open(device)
        .and_then(|mut file| file.read_exact(&mut prefix))
        .map_err(|_| missing())?;
    if prefix.starts_with(b"LUKS\xba\xbe\x00\x02")
        || prefix
            .chunks(4096)
            .skip(1)
            .any(|chunk| chunk.starts_with(b"SKUL\xba\xbe\x00\x02"))
    {
        return Ok(Header::Luks2);
    }
    Ok(if prefix.iter().all(|&byte| byte == 0) {
        Header::Blank
    } else {
        Header::Other
    })
}

#[allow(clippy::result_large_err)]
fn verify_key(device: &Path, uuid: Uuid, key: &[u8; 32]) -> Result<bool, Status> {
    Ok(matches_uuid(device, uuid)? && test_passphrase(device, key)?)
}

#[allow(clippy::result_large_err)]
fn matches_uuid(device: &Path, uuid: Uuid) -> Result<bool, Status> {
    Ok(read_luks_uuid(device)? == uuid)
}

#[allow(clippy::result_large_err)]
fn read_luks_uuid(device: &Path) -> Result<Uuid, Status> {
    let output = host_command(
        Command::new("cryptsetup").arg("luksUUID").arg(device),
        "could not verify LUKS identity",
    )?;
    std::str::from_utf8(&output.stdout)
        .map_err(|_| missing())?
        .trim()
        .parse()
        .map_err(|_| missing())
}

#[allow(clippy::result_large_err)]
fn test_passphrase(device: &Path, key: &[u8; 32]) -> Result<bool, Status> {
    let status = key_status(
        Command::new("cryptsetup")
            .args([
                "open",
                "--type",
                "luks2",
                "--test-passphrase",
                "--key-file",
                "-",
                "--keyfile-size",
                "32",
            ])
            .arg(device),
        key,
    )?;
    match status.code() {
        Some(0) => Ok(true),
        Some(2) => Ok(false),
        _ => Err(Status::failed_precondition("could not verify LUKS key")),
    }
}

#[allow(clippy::result_large_err)]
fn key_status(command: &mut Command, key: &[u8; 32]) -> Result<std::process::ExitStatus, Status> {
    let error = || Status::unavailable("could not run LUKS operation");
    let mut child = bounded_command(command)?
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| error())?;
    let written = child.stdin.take().expect("piped key input").write_all(key);
    let status = child.wait().map_err(|_| error())?;
    check_exit(status)?;
    written.map_err(|_| error())?;
    Ok(status)
}

#[allow(clippy::result_large_err)]
fn key_command(command: &mut Command, key: &[u8; 32]) -> Result<(), Status> {
    if !key_status(command, key)?.success() {
        return Err(Status::failed_precondition("LUKS operation failed"));
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
pub(super) fn block_number(path: &Path) -> Result<String, Status> {
    #[cfg(test)]
    if super::test_host::path(Path::new("dev")).is_some_and(|dev| path.starts_with(dev)) {
        return fs::read_to_string(path).map_err(|_| missing());
    }
    let metadata = fs::metadata(path).map_err(|_| missing())?;
    if !metadata.file_type().is_block_device() {
        return Err(missing());
    }
    let device = metadata.rdev();
    Ok(format!(
        "{}:{}",
        rustix::fs::major(device),
        rustix::fs::minor(device)
    ))
}

#[allow(clippy::result_large_err)]
pub(super) fn block_bytes(path: &Path) -> Result<u64, Status> {
    let output = host_command(
        Command::new("blockdev").arg("--getsize64").arg(path),
        "could not inspect device geometry",
    )?;
    std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .filter(|bytes| *bytes != 0)
        .ok_or_else(missing)
}

fn missing() -> Status {
    Status::failed_precondition("storage block device is unverified")
}

fn quarantined() -> Status {
    Status::failed_precondition("unexpected LUKS header or key; volume quarantined")
}
