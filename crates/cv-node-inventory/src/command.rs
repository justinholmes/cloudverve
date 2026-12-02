use std::{
    io::{self, Read},
    os::{fd::AsFd, unix::process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    fs::{fcntl_setfl, OFlags},
    io::Errno,
    process::{kill_process_group, Pid, Signal},
};

use crate::MAX_INVENTORY_BYTES;

const MAX_STDOUT: usize = MAX_INVENTORY_BYTES;
const MAX_STDERR: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub struct ProbeCommands {
    pub ip: PathBuf,
    pub bpftool: PathBuf,
    pub cloud_hypervisor: PathBuf,
    pub drbdadm: PathBuf,
    pub nft: PathBuf,
    pub timeout: Duration,
}

impl Default for ProbeCommands {
    fn default() -> Self {
        Self {
            ip: "/usr/sbin/ip".into(),
            bpftool: "/usr/sbin/bpftool".into(),
            cloud_hypervisor: "/usr/bin/cloud-hypervisor".into(),
            drbdadm: "/usr/sbin/drbdadm".into(),
            nft: "/usr/sbin/nft".into(),
            timeout: Duration::from_secs(5),
        }
    }
}

/// Successful commands return stdout. Nonzero exit status is represented by
/// `None`, and process launch or I/O failures are returned as errors.
pub trait CommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<Option<Vec<u8>>>;
}

pub struct SystemCommandRunner<'a> {
    commands: &'a ProbeCommands,
}

impl<'a> SystemCommandRunner<'a> {
    pub fn new(commands: &'a ProbeCommands) -> Self {
        Self { commands }
    }
}

impl CommandRunner for SystemCommandRunner<'_> {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<Option<Vec<u8>>> {
        let path = match program {
            "ip" => &self.commands.ip,
            "bpftool" => &self.commands.bpftool,
            "cloud-hypervisor" => &self.commands.cloud_hypervisor,
            "drbdadm" => &self.commands.drbdadm,
            "nft" => &self.commands.nft,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unknown probe command",
                ))
            }
        };
        run(path, args, self.commands.timeout)
    }
}

fn run(program: &Path, args: &[&str], timeout: Duration) -> io::Result<Option<Vec<u8>>> {
    if !program.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "probe command must be an absolute path",
        ));
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid probe timeout"))?;
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()?;
    let result = capture(&mut child, deadline);
    if result.is_err() {
        // A descendant may still hold a pipe open after the direct child exits.
        let _ = kill_process_group(Pid::from_child(&child), Signal::KILL);
        let _ = child.kill();
        child.wait()?;
    }
    result
}

fn capture(child: &mut Child, deadline: Instant) -> io::Result<Option<Vec<u8>>> {
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    for fd in stdout
        .iter()
        .map(AsFd::as_fd)
        .chain(stderr.iter().map(AsFd::as_fd))
    {
        fcntl_setfl(fd, OFlags::NONBLOCK)?;
    }

    let mut output = Vec::new();
    let mut stderr_size = 0;
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "probe command timed out"))?;
        if stdout.is_none() && stderr.is_none() {
            if let Some(status) = child.try_wait()? {
                return Ok(status.success().then_some(output));
            }
            std::thread::sleep(remaining.min(Duration::from_millis(10)));
            continue;
        }

        let mut pipes = stdout
            .iter()
            .map(AsFd::as_fd)
            .chain(stderr.iter().map(AsFd::as_fd))
            .map(|fd| PollFd::from_borrowed_fd(fd, PollFlags::IN))
            .collect::<Vec<_>>();
        let timeout = Timespec::try_from(remaining)
            .map_err(|source| io::Error::new(io::ErrorKind::InvalidInput, source))?;
        match poll(&mut pipes, Some(&timeout)) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(source) => return Err(source.into()),
        }

        let stdout_size = output.len();
        read_pipe(&mut stdout, stdout_size, MAX_STDOUT, "stdout", |chunk| {
            output.extend_from_slice(chunk);
        })?;
        read_pipe(&mut stderr, stderr_size, MAX_STDERR, "stderr", |chunk| {
            stderr_size += chunk.len();
        })?;
    }
}

fn read_pipe(
    pipe: &mut Option<impl Read>,
    size: usize,
    limit: usize,
    stream: &str,
    consume: impl FnOnce(&[u8]),
) -> io::Result<()> {
    if let Some(reader) = pipe {
        let mut buffer = [0; 8192];
        let length = buffer.len().min(limit - size + 1);
        match reader.read(&mut buffer[..length]) {
            Ok(0) => *pipe = None,
            Ok(count) if count > limit - size => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("probe command {stream} limit exceeded"),
                ));
            }
            Ok(count) => consume(&buffer[..count]),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_absolute_override_and_fixed_environment() {
        let commands = ProbeCommands {
            ip: "/usr/bin/env".into(),
            nft: "nft".into(),
            ..ProbeCommands::default()
        };
        let runner = SystemCommandRunner::new(&commands);
        let environment = runner.run("ip", &[]).unwrap().unwrap();
        let mut vars: Vec<_> = std::str::from_utf8(&environment).unwrap().lines().collect();
        vars.sort_unstable();
        assert_eq!(vars, ["LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"]);
        assert_eq!(
            runner.run("nft", &[]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn times_out_with_running_child_or_inherited_pipe() {
        for script in ["exec /bin/sleep 30", "/bin/sleep 30 & exit"] {
            let start = Instant::now();
            let error = run(
                Path::new("/bin/sh"),
                &["-c", script],
                Duration::from_millis(100),
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(start.elapsed() < Duration::from_secs(3));
        }
    }

    #[test]
    fn enforces_both_output_limits() {
        let shell = Path::new("/bin/sh");
        let timeout = Duration::from_secs(5);
        let exact = format!("/usr/bin/head -c {MAX_STDOUT} /dev/zero");
        assert_eq!(
            run(shell, &["-c", &exact], timeout).unwrap().unwrap().len(),
            MAX_STDOUT
        );
        for (stream, script) in [
            (
                "stdout",
                format!("/usr/bin/head -c {} /dev/zero", MAX_STDOUT + 1),
            ),
            (
                "stderr",
                format!("/usr/bin/head -c {} /dev/zero >&2", MAX_STDERR + 1),
            ),
        ] {
            let error = run(shell, &["-c", &script], timeout).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error.to_string().contains(stream));
        }
    }
}
