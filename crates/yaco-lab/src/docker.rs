//! A thin wrapper of the `docker` command.
//!
//! The command and not the Docker API, because it brings image builds,
//! contexts and rootless Docker with no code here.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use anyhow::Context;

/// Runs `docker` and returns its standard output.
pub fn run(args: &[&str]) -> anyhow::Result<String> {
    let output = Command::new("docker")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .context("cannot run docker. Is it installed?")?;
    stdout_of(args, output)
}

/// Runs `docker` with `input` as its standard input.
pub fn run_with_input(args: &[&str], input: &str) -> anyhow::Result<String> {
    let mut child = Command::new("docker")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot run docker. Is it installed?")?;
    // A failed command can close its input early. Its exit status tells more than the write error.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    stdout_of(args, child.wait_with_output()?)
}

/// Runs `docker` on the terminal of the user, for output that the user follows.
pub fn run_on_terminal(args: &[&str]) -> anyhow::Result<()> {
    let status = Command::new("docker")
        .args(args)
        .status()
        .context("cannot run docker. Is it installed?")?;
    anyhow::ensure!(status.success(), "docker {} failed", args[0]);
    Ok(())
}

fn stdout_of(args: &[&str], output: Output) -> anyhow::Result<String> {
    anyhow::ensure!(
        output.status.success(),
        "docker {} failed: {}",
        args[0],
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8(output.stdout)?)
}
