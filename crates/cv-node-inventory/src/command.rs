use std::{io, time::Duration};

use cv_hostcmd::{Argument, HostCommand, Tool};

#[derive(Clone, Debug)]
pub struct ProbeCommands {
    pub timeout: Duration,
}

impl Default for ProbeCommands {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
        }
    }
}

/// Successful commands return stdout. Nonzero exits return `None`.
pub trait CommandRunner {
    fn run(&self, tool: Tool, args: &[Argument]) -> io::Result<Option<Vec<u8>>>;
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
    fn run(&self, tool: Tool, args: &[Argument]) -> io::Result<Option<Vec<u8>>> {
        let output = HostCommand::new(tool)
            .args(args.iter().cloned())
            .output(self.commands.timeout)?;
        Ok(output.status.success().then_some(output.stdout))
    }
}
