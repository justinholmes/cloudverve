use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    os::{fd::AsFd, unix::process::CommandExt},
    path::Path,
    process::{Child, ChildStdin, Command, Output, Stdio},
    time::{Duration, Instant},
};

use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    fs::{fcntl_setfl, OFlags},
    io::Errno,
    process::{kill_process_group, Pid, Signal},
};
use zeroize::Zeroizing;

use super::Input;

const MAX_STDOUT: usize = 1024 * 1024;
const MAX_STDERR: usize = 64 * 1024;
const PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

pub(super) fn spawn<'a>(
    program: &Path,
    args: &[OsString],
    deadline: Instant,
    input: Input<'a>,
    descriptor: Option<File>,
    background_reap: bool,
    capture_stdout: bool,
) -> io::Result<RunningCommand<'a>> {
    let (stdin, bytes) = match (input, descriptor) {
        (Input::Null, None) => (Stdio::null(), &[][..]),
        (Input::Bytes(bytes), None) => (Stdio::piped(), bytes),
        (Input::Memfd { file }, None) | (Input::Null, Some(file)) => (file.into(), &[][..]),
        _ => unreachable!("descriptor is the only input to a qualification worker"),
    };
    let child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", PATH)
        .env("LC_ALL", "C")
        .stdin(stdin)
        .stdout(if capture_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()?;
    Ok(RunningCommand {
        child: Some(child),
        deadline,
        bytes,
        background_reap,
    })
}

#[must_use = "wait for the command to complete"]
pub struct RunningCommand<'a> {
    child: Option<Child>,
    deadline: Instant,
    bytes: &'a [u8],
    background_reap: bool,
}

impl RunningCommand<'_> {
    pub fn wait(mut self) -> io::Result<Output> {
        let (output, write_error) =
            capture(self.child.as_mut().unwrap(), self.deadline, self.bytes)?;
        self.child = None;
        write_error.map_or(Ok(output), Err)
    }
}

impl Drop for RunningCommand<'_> {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // Keep the leader unreaped while draining pipes. Even if it exited,
            // descendants can still hold them open and share its process group.
            let _ = kill_process_group(Pid::from_child(&child), Signal::KILL);
            let _ = child.kill();
            if self.background_reap {
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
            } else {
                let _ = child.wait();
            }
        }
    }
}

fn capture(
    child: &mut Child,
    deadline: Instant,
    mut bytes: &[u8],
) -> io::Result<(Output, Option<io::Error>)> {
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let mut stdin = child.stdin.take();
    for fd in stdout
        .iter()
        .map(AsFd::as_fd)
        .chain(stderr.iter().map(AsFd::as_fd))
        .chain(stdin.iter().map(AsFd::as_fd))
    {
        fcntl_setfl(fd, OFlags::NONBLOCK)?;
    }

    let mut out = Zeroizing::new(Vec::new());
    let mut err = Zeroizing::new(Vec::new());
    let mut write_error = None;
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "host command timed out"))?;
        if bytes.is_empty() {
            stdin = None;
        }
        let mut pipes = [
            stdout.as_ref().map(|pipe| PollFd::new(pipe, PollFlags::IN)),
            stderr.as_ref().map(|pipe| PollFd::new(pipe, PollFlags::IN)),
            stdin.as_ref().map(|pipe| PollFd::new(pipe, PollFlags::OUT)),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
        if pipes.is_empty() {
            if let Some(status) = child.try_wait()? {
                let output = Output {
                    status,
                    stdout: std::mem::take(&mut *out),
                    stderr: std::mem::take(&mut *err),
                };
                return Ok((output, write_error.filter(|_| status.success())));
            }
            std::thread::sleep(remaining.min(Duration::from_millis(10)));
            continue;
        }
        let timeout = Timespec::try_from(remaining)
            .map_err(|source| io::Error::new(io::ErrorKind::InvalidInput, source))?;
        match poll(&mut pipes, Some(&timeout)) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(source) => return Err(source.into()),
        }
        read_pipe(&mut stdout, &mut out, MAX_STDOUT, "stdout")?;
        read_pipe(&mut stderr, &mut err, MAX_STDERR, "stderr")?;
        write_pipe(&mut stdin, &mut bytes, &mut write_error);
    }
}

fn read_pipe(
    pipe: &mut Option<impl Read>,
    output: &mut Vec<u8>,
    limit: usize,
    stream: &str,
) -> io::Result<()> {
    if let Some(reader) = pipe {
        let mut buffer = Zeroizing::new([0u8; 8192]);
        let room = limit - output.len();
        let length = buffer.len().min(room + 1);
        match reader.read(&mut buffer[..length]) {
            Ok(0) => *pipe = None,
            Ok(count) if count > room => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("host command {stream} limit exceeded"),
                ))
            }
            Ok(count) => output.extend_from_slice(&buffer[..count]),
            Err(error) if retry(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_pipe(
    pipe: &mut Option<ChildStdin>,
    bytes: &mut &[u8],
    write_error: &mut Option<io::Error>,
) {
    if let Some(writer) = pipe {
        match writer.write(bytes) {
            Ok(count) => *bytes = &bytes[count..],
            Err(error) if retry(&error) => {}
            Err(error) => {
                *pipe = None;
                *write_error = Some(error);
            }
        }
    }
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn shell(
        command: &str,
        args: &[OsString],
        timeout: Duration,
        input: Input<'_>,
    ) -> io::Result<Output> {
        let mut argv = vec!["-c".into(), command.into(), "hostcmd-test".into()];
        argv.extend_from_slice(args);
        spawn(
            Path::new("/bin/sh"),
            &argv,
            Instant::now() + timeout,
            input,
            None,
            false,
            true,
        )?
        .wait()
    }

    #[test]
    fn clears_environment_and_defaults_to_null_stdin() {
        let output = spawn(
            Path::new("/usr/bin/env"),
            &[],
            Instant::now() + TIMEOUT,
            Input::Null,
            None,
            false,
            true,
        )
        .unwrap()
        .wait()
        .unwrap();
        assert!(output.status.success());
        let mut vars: Vec<_> = std::str::from_utf8(&output.stdout)
            .unwrap()
            .lines()
            .collect();
        vars.sort_unstable();
        assert_eq!(vars, ["LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"]);
        assert!(shell("test -c /proc/self/fd/0", &[], TIMEOUT, Input::Null)
            .unwrap()
            .status
            .success());
    }

    #[test]
    fn timeout_kills_the_process_group_and_reaps_its_leader() {
        let directory = tempfile::tempdir().unwrap();
        let pid_file = directory.path().join("pids");
        let error = shell(
            "/bin/sleep 30 & printf '%s %s\\n' \"$$\" \"$!\" > \"$1\"; exit",
            &[pid_file.as_os_str().to_owned()],
            Duration::from_millis(500),
            Input::Null,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);

        let pids = fs::read_to_string(pid_file).unwrap();
        let pids: Vec<_> = pids.split_ascii_whitespace().collect();
        let proc = |pid| PathBuf::from("/proc").join(pid);
        assert!(!proc(pids[0]).exists(), "command leader was not reaped");
        let child_stat = proc(pids[1]).join("stat");
        let deadline = Instant::now() + TIMEOUT;
        while fs::read_to_string(&child_stat).is_ok_and(|stat| {
            stat.rsplit_once(") ")
                .is_some_and(|(_, fields)| !fields.starts_with("Z "))
        }) {
            assert!(
                Instant::now() < deadline,
                "command descendant is still running"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn caps_both_output_streams() {
        let exact = format!("/usr/bin/head -c {MAX_STDOUT} /dev/zero");
        let output = shell(&exact, &[], TIMEOUT, Input::Null).unwrap();
        assert_eq!(output.stdout.len(), MAX_STDOUT);
        for (stream, command) in [
            (
                "stdout",
                format!("/usr/bin/head -c {} /dev/zero", MAX_STDOUT + 1),
            ),
            (
                "stderr",
                format!("/usr/bin/head -c {} /dev/zero >&2", MAX_STDERR + 1),
            ),
        ] {
            let error = shell(&command, &[], TIMEOUT, Input::Null).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error.to_string().contains(stream));
        }
    }

    #[test]
    fn pipes_bytes_or_passes_seekable_input() {
        let bytes = vec![42; 256 * 1024];
        for (kind, input) in [
            ("-p", Input::Bytes(&bytes)),
            ("-f", Input::seekable(&bytes).unwrap()),
        ] {
            let output = shell(
                "test \"$1\" /proc/self/fd/0 && /bin/cat",
                &[kind.into()],
                TIMEOUT,
                input,
            )
            .unwrap();
            assert!(output.status.success());
            assert_eq!(output.stdout, bytes);
        }
    }
}
