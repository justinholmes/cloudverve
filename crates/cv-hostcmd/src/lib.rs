//! Bounded execution of the node's allowlisted host tools.

#[cfg(test)]
mod guard;
mod process;
mod tool;

use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Seek, Write},
    path::{Path, PathBuf},
    process::Output,
    time::{Duration, Instant},
};

pub use process::RunningCommand;
use rustix::fs::{memfd_create, MemfdFlags};
pub use tool::{Tool, ToolPaths};

#[derive(Clone)]
pub struct Argument {
    text: OsString,
    kind: ArgumentKind,
}

#[derive(Clone, Copy)]
enum ArgumentKind {
    Value,
    Flag,
    StdinName,
}

impl Argument {
    pub fn value(value: impl AsRef<OsStr>) -> Self {
        Self::new(value, ArgumentKind::Value)
    }

    pub fn as_os_str(&self) -> &OsStr {
        &self.text
    }

    pub fn flag(flag: &'static str) -> Self {
        Self::new(flag, ArgumentKind::Flag)
    }

    #[doc(hidden)]
    pub fn literal(text: &'static str) -> Self {
        if text.starts_with('-') && text != "-" {
            Self::flag(text)
        } else {
            Self::value(text)
        }
    }

    fn new(text: impl AsRef<OsStr>, kind: ArgumentKind) -> Self {
        Self {
            text: text.as_ref().to_owned(),
            kind,
        }
    }

    fn checked(&self) -> io::Result<&OsStr> {
        let bytes = self.text.as_encoded_bytes();
        let starts_with_dash = bytes.starts_with(b"-");
        let valid = match self.kind {
            ArgumentKind::Value => !starts_with_dash,
            ArgumentKind::Flag => starts_with_dash && bytes != b"-",
            ArgumentKind::StdinName => bytes == b"-",
        };
        if !valid || bytes.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid host command argument",
            ));
        }
        Ok(&self.text)
    }
}

/// String literals are command syntax. Expressions are always treated as values.
#[macro_export]
macro_rules! args {
    ($($tokens:tt)*) => { $crate::host_args!([] $($tokens)*) };
}

#[doc(hidden)]
#[macro_export]
macro_rules! host_args {
    ([$($args:expr,)*]) => { [$($args,)*] };
    ([$($args:expr,)*] $text:literal $(, $($rest:tt)*)?) => {
        $crate::host_args!([$($args,)* $crate::Argument::literal($text),] $($($rest)*)?)
    };
    ([$($args:expr,)*] $value:expr $(, $($rest:tt)*)?) => {
        $crate::host_args!([$($args,)* $crate::Argument::value($value),] $($($rest)*)?)
    };
}

#[derive(Default)]
pub enum Input<'a> {
    #[default]
    Null,
    Bytes(&'a [u8]),
    #[non_exhaustive]
    Memfd {
        file: File,
    },
}

impl Input<'_> {
    /// For tools like `ip route restore` that seek on stdin.
    pub fn seekable(bytes: &[u8]) -> io::Result<Self> {
        let mut file = File::from(memfd_create("cv-hostcmd-stdin", MemfdFlags::CLOEXEC)?);
        file.write_all(bytes)?;
        file.rewind()?;
        Ok(Self::Memfd { file })
    }
}

enum Program {
    Tool(Tool),
    CurrentExe(PathBuf),
    #[cfg(any(test, feature = "test-support"))]
    Fixture(PathBuf),
}

pub struct HostCommand {
    program: Program,
    args: Vec<Argument>,
    namespace: Option<Argument>,
    drbd_helpers: bool,
    capture_stdout: bool,
}

impl HostCommand {
    pub fn new(tool: Tool) -> Self {
        Self::for_program(Program::Tool(tool))
    }

    pub fn current_exe() -> io::Result<Self> {
        Ok(Self::for_program(Program::CurrentExe(
            std::env::current_exe()?,
        )))
    }

    fn for_program(program: Program) -> Self {
        Self {
            program,
            args: Vec::new(),
            namespace: None,
            drbd_helpers: false,
            capture_stdout: true,
        }
    }

    pub fn netns_exec(namespace: &str, tool: Tool) -> Self {
        let mut command = Self::new(tool);
        command.namespace = Some(Argument::value(namespace));
        command
    }

    pub fn drbdadm(dry_run: bool) -> Self {
        let mut command = Self::new(Tool::DrbdAdm);
        command.drbd_helpers = true;
        // Metadata operations only need the exit status. A successful dump
        // can contain a large bitmap, so discard it in the child.
        command.capture_stdout = dry_run;
        command
    }

    pub fn args(&mut self, args: impl IntoIterator<Item = Argument>) -> &mut Self {
        self.args.extend(args);
        self
    }

    pub fn arg(&mut self, value: impl AsRef<OsStr>) -> &mut Self {
        self.args.push(Argument::value(value));
        self
    }

    pub fn flag(&mut self, flag: &'static str) -> &mut Self {
        self.args.push(Argument::flag(flag));
        self
    }

    /// The sole `-` value accepted by cryptsetup is the key file on stdin.
    pub fn cryptsetup_key_stdin(&mut self) -> &mut Self {
        assert!(matches!(self.program, Program::Tool(Tool::Cryptsetup)));
        self.stdin_option("--key-file")
    }

    pub fn nft_stdin(&mut self) -> &mut Self {
        assert!(matches!(self.program, Program::Tool(Tool::Nft)));
        self.stdin_option("-f")
    }

    fn stdin_option(&mut self, flag: &'static str) -> &mut Self {
        self.flag(flag);
        self.args.push(Argument::new("-", ArgumentKind::StdinName));
        self
    }

    /// DRBD emits flags and operands as tokens. Long options with values are
    /// emitted as one token (`--option=value`). Validate the value separately.
    pub fn drbd_plan_args(&mut self, args: &[String]) -> io::Result<&mut Self> {
        if !matches!(
            self.program,
            Program::Tool(Tool::DrbdSetup | Tool::DrbdMeta)
        ) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DRBD tool",
            ));
        }
        for arg in args {
            let argument = match arg.split_once('=') {
                Some((flag, value)) if flag.starts_with("--") => {
                    if flag.len() <= 2
                        || !flag[2..]
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "invalid DRBD plan option",
                        ));
                    }
                    Argument::value(value).checked()?;
                    Argument::new(arg, ArgumentKind::Flag)
                }
                _ => match arg.as_str() {
                    "--set-defaults" | "--diskless" | "--force" | "--assume-clean" | "-f" => {
                        Argument::new(arg, ArgumentKind::Flag)
                    }
                    _ => Argument::value(arg),
                },
            };
            argument.checked()?;
            self.args.push(argument);
        }
        Ok(self)
    }

    pub fn check_command<'a>(
        &self,
        secrets: impl Iterator<Item = &'a [u8]> + Clone,
    ) -> io::Result<()> {
        let paths = ToolPaths::configured();
        let program = match &self.program {
            Program::Tool(tool) => paths.path(*tool),
            Program::CurrentExe(path) => path,
            #[cfg(any(test, feature = "test-support"))]
            Program::Fixture(path) => path,
        };
        let mut programs = vec![program];
        if self.namespace.is_some() {
            programs.push(paths.path(Tool::Ip));
        }
        if self.drbd_helpers {
            programs.extend([paths.path(Tool::DrbdSetup), paths.path(Tool::DrbdMeta)]);
        }
        for path in programs {
            check_child_arguments(path.as_os_str().as_encoded_bytes(), secrets.clone())?;
        }
        for arg in self.namespace.iter().chain(&self.args) {
            check_child_arguments(arg.checked()?.as_encoded_bytes(), secrets.clone())?;
        }
        Ok(())
    }

    pub fn output(&self, timeout: Duration) -> io::Result<Output> {
        self.output_with_input(timeout, Input::Null)
    }

    pub fn output_with_input(&self, timeout: Duration, input: Input<'_>) -> io::Result<Output> {
        self.spawn(timeout, input)?.wait()
    }

    pub fn spawn<'a>(&self, timeout: Duration, input: Input<'a>) -> io::Result<RunningCommand<'a>> {
        self.start(timeout, input, None, false)
    }

    /// A self-exec worker can receive an already opened block device on stdin.
    /// On a stuck kernel I/O, send SIGKILL and reap off the caller's thread.
    pub fn spawn_with_descriptor(
        &self,
        timeout: Duration,
        descriptor: File,
    ) -> io::Result<RunningCommand<'static>> {
        if matches!(self.program, Program::Tool(_)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "descriptor input requires self-exec",
            ));
        }
        self.start(timeout, Input::Null, Some(descriptor), true)
    }

    fn start<'a>(
        &self,
        timeout: Duration,
        input: Input<'a>,
        descriptor: Option<File>,
        background_reap: bool,
    ) -> io::Result<RunningCommand<'a>> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .filter(|_| !timeout.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid host command timeout")
            })?;
        self.check_command(std::iter::empty())?;
        let paths = ToolPaths::configured();
        let binary = match &self.program {
            Program::Tool(tool) => require_tool(paths, *tool)?,
            // Execute the running inode, even if the installed path changed.
            Program::CurrentExe(_) => Path::new("/proc/self/exe").to_owned(),
            #[cfg(any(test, feature = "test-support"))]
            Program::Fixture(path) => path.clone(),
        };
        let mut args = Vec::new();
        let program = if let Some(namespace) = &self.namespace {
            args.extend([
                OsString::from("netns"),
                "exec".into(),
                namespace.text.clone(),
                binary.into(),
            ]);
            require_tool(paths, Tool::Ip)?
        } else {
            binary
        };
        if self.drbd_helpers {
            args.extend([
                OsString::from("-s"),
                require_tool(paths, Tool::DrbdSetup)?.into(),
                "-m".into(),
                require_tool(paths, Tool::DrbdMeta)?.into(),
            ]);
        }
        args.extend(self.args.iter().map(|arg| arg.text.clone()));
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "host command timed out before launch",
            ));
        }
        process::spawn(
            &program,
            &args,
            deadline,
            input,
            descriptor,
            background_reap,
            self.capture_stdout,
        )
    }
}

pub fn check_child_arguments<'a>(
    proposed: &[u8],
    mut secrets: impl Iterator<Item = &'a [u8]>,
) -> io::Result<()> {
    if proposed == b"--shared-secret"
        || proposed.starts_with(b"--shared-secret=")
        || secrets.any(|secret| {
            !secret.is_empty()
                && proposed
                    .windows(secret.len())
                    .any(|window| window == secret)
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "host tool would expose a credential in process arguments",
        ));
    }
    Ok(())
}

pub fn drbd_plan_tool(program: &OsStr) -> io::Result<Tool> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(path) = test_support::tool_path(Tool::DrbdSetup) {
        return [Tool::DrbdSetup, Tool::DrbdMeta]
            .into_iter()
            .find(|&tool| path.with_file_name(tool.name()).as_os_str() == program)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unrecognized DRBD fixture tool",
                )
            });
    }
    ToolPaths::configured().drbd_plan_tool(program)
}

fn require_tool(paths: &ToolPaths, tool: Tool) -> io::Result<PathBuf> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(path) = test_support::tool_path(tool) {
        return Ok(path);
    }
    paths.require(tool).map(Path::to_owned)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support {
    use std::{
        cell::RefCell,
        path::{Path, PathBuf},
        sync::OnceLock,
    };

    use super::{HostCommand, Program, Tool};

    static PROCESS_TOOLS: OnceLock<PathBuf> = OnceLock::new();

    /// For fixture commands used from background threads in an isolated test process.
    pub fn use_tools_in_test_process(directory: &Path) {
        PROCESS_TOOLS.set(directory.into()).unwrap();
    }

    thread_local! {
        static TOOLS: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    }

    pub fn with_tools<T>(directory: &Path, run: impl FnOnce() -> T) -> T {
        struct Reset(Option<PathBuf>);
        impl Drop for Reset {
            fn drop(&mut self) {
                TOOLS.replace(self.0.take());
            }
        }
        let _reset = Reset(TOOLS.replace(Some(directory.into())));
        run()
    }

    pub(super) fn tool_path(tool: Tool) -> Option<PathBuf> {
        TOOLS.with_borrow(|directory| {
            directory
                .as_ref()
                .or_else(|| PROCESS_TOOLS.get())
                .map(|dir| dir.join(tool.name()))
        })
    }

    pub fn worker_fixture(path: &Path) -> HostCommand {
        HostCommand::for_program(Program::Fixture(path.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_expressions_cannot_inject_options_or_nuls() {
        for value in ["--verbose", "-", "node\0name"] {
            let error = HostCommand::new(Tool::Ip)
                .args(args!["-j", "link", "show", "dev", value])
                .check_command(std::iter::empty())
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        assert!(HostCommand::new(Tool::Cryptsetup)
            .cryptsetup_key_stdin()
            .check_command(std::iter::empty())
            .is_ok());
        assert!(HostCommand::new(Tool::Nft)
            .nft_stdin()
            .check_command(std::iter::empty())
            .is_ok());
        assert!(HostCommand::netns_exec("-malformed", Tool::Conntrack)
            .check_command(std::iter::empty())
            .is_err());
    }

    #[test]
    fn reexecutes_the_running_binary() {
        let output = HostCommand::current_exe()
            .unwrap()
            .flag("--list")
            .output(Duration::from_secs(5))
            .unwrap();
        assert!(output.status.success());
        assert!(String::from_utf8(output.stdout)
            .unwrap()
            .contains("tests::reexecutes_the_running_binary"));
    }

    #[test]
    fn detects_secret_values_and_drbd_credential_options() {
        let mut command = HostCommand::new(Tool::DrbdSetup);
        command.arg("prefix-fixture-secret-suffix");
        assert!(command
            .check_command([&b"fixture-secret"[..]].into_iter())
            .is_err());
        assert!(HostCommand::new(Tool::DrbdSetup)
            .flag("--shared-secret=hidden")
            .check_command(std::iter::empty())
            .is_err());
    }
}
