//! Trait-abstracted tmux command execution engine with bounded output capture.
//!
//! Never invokes a shell (`sh -c`). Always executes `tmux` directly via
//! `std::process::Command` with explicit argument arrays and hard byte caps on
//! both stdout and stderr to prevent unbounded-memory DoS.

use std::collections::VecDeque;
use std::io::{self, Read};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

/// Default maximum number of bytes captured from `tmux` stdout (4 MiB).
pub const DEFAULT_MAX_STDOUT_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum number of bytes captured from `tmux` stderr (256 KiB).
pub const DEFAULT_MAX_STDERR_BYTES: usize = 256 * 1024;

/// Clean error message returned when `tmux` is not installed or unavailable on `PATH`.
pub const TMUX_NOT_FOUND_MSG: &str = "tmux binary not found on PATH; install tmux (e.g. 'brew install tmux' or 'apt install tmux') to use agentmux";

/// Abstraction over `tmux` command invocation, enabling deterministic offline testing.
pub trait TmuxRunner {
    /// Execute `tmux` with the given explicit argument array and return captured stdout.
    fn run(&self, args: &[String]) -> Result<String, String>;

    /// Check whether `tmux` is available to run commands.
    fn is_available(&self) -> bool;
}

/// Real `tmux` runner executing `Command::new("tmux")` directly without a shell.
#[derive(Debug, Clone)]
pub struct SystemTmuxRunner {
    binary: String,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
}

impl Default for SystemTmuxRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemTmuxRunner {
    /// Create a runner using `tmux` on `PATH` with a 4 MiB stdout cap.
    pub fn new() -> Self {
        Self {
            binary: "tmux".to_string(),
            max_stdout_bytes: DEFAULT_MAX_STDOUT_BYTES,
            max_stderr_bytes: DEFAULT_MAX_STDERR_BYTES,
        }
    }

    /// Create a runner targeting an explicit executable path (useful for testing).
    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
            max_stdout_bytes: DEFAULT_MAX_STDOUT_BYTES,
            max_stderr_bytes: DEFAULT_MAX_STDERR_BYTES,
        }
    }

    /// Override the maximum stdout byte cap (clamped to at least 1 byte).
    pub fn with_max_stdout_bytes(mut self, max_bytes: usize) -> Self {
        self.max_stdout_bytes = max_bytes.max(1);
        self
    }

    /// Override the maximum stderr byte cap (clamped to at least 1 byte).
    pub fn with_max_stderr_bytes(mut self, max_bytes: usize) -> Self {
        self.max_stderr_bytes = max_bytes.max(1);
        self
    }
}

impl TmuxRunner for SystemTmuxRunner {
    fn run(&self, args: &[String]) -> Result<String, String> {
        if self.binary.trim().is_empty() || self.binary.contains('\0') {
            return Err("invalid tmux binary path".to_string());
        }
        for (idx, arg) in args.iter().enumerate() {
            if arg.contains('\0') {
                return Err(format!("tmux argument at index {idx} contains a NUL byte"));
            }
        }

        let mut child = Command::new(&self.binary)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    TMUX_NOT_FOUND_MSG.to_string()
                } else {
                    format!("failed to spawn tmux: {err}")
                }
            })?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "failed to capture tmux stdout pipe".to_string())?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| "failed to capture tmux stderr pipe".to_string())?;

        // Read stderr concurrently on a helper thread so full OS pipe buffers
        // on stdout/stderr can never deadlock the child process.
        let max_stderr = self.max_stderr_bytes;
        let stderr_handle = thread::spawn(move || read_bounded(stderr, max_stderr));

        let stdout_res = read_bounded(stdout, self.max_stdout_bytes);

        match stdout_res {
            Ok((_, true)) => {
                // Terminate and reap the child so it cannot hang on a closed pipe or leak a zombie.
                let _ = child.kill();
                let _ = stderr_handle.join();
                let _ = child.wait();
                Err(format!(
                    "tmux stdout exceeded {} byte safety limit",
                    self.max_stdout_bytes
                ))
            }
            Err(err) => {
                let _ = child.kill();
                let _ = stderr_handle.join();
                let _ = child.wait();
                Err(format!("failed to read tmux stdout: {err}"))
            }
            Ok((stdout_bytes, false)) => {
                let (stderr_bytes, stderr_truncated) = match stderr_handle.join() {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(err)) => {
                        let _ = child.wait();
                        return Err(format!("failed to read tmux stderr: {err}"));
                    }
                    Err(_) => {
                        let _ = child.wait();
                        return Err("stderr reader thread panicked unexpectedly".to_string());
                    }
                };

                let status = child
                    .wait()
                    .map_err(|err| format!("failed waiting for tmux process: {err}"))?;

                if status.success() {
                    Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
                } else {
                    let code = status
                        .code()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "signal".to_string());
                    let stderr_text = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
                    if stderr_text.is_empty() {
                        Err(format!("tmux exited with status {code}"))
                    } else if stderr_truncated {
                        Err(format!(
                            "tmux exited with status {code}: {stderr_text} (stderr truncated)"
                        ))
                    } else {
                        Err(format!("tmux exited with status {code}: {stderr_text}"))
                    }
                }
            }
        }
    }

    fn is_available(&self) -> bool {
        self.run(&["-V".to_string()]).is_ok()
    }
}

/// Read at most `max_bytes` from `reader`, returning `(bytes, was_truncated)`.
///
/// Allocates at most `max_bytes + 1` bytes even on unbounded streams.
pub fn read_bounded<R: Read>(mut reader: R, max_bytes: usize) -> io::Result<(Vec<u8>, bool)> {
    let cap = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    reader.by_ref().take(cap as u64).read_to_end(&mut buf)?;
    let truncated = buf.len() > max_bytes;
    if truncated {
        buf.truncate(max_bytes);
    }
    Ok((buf, truncated))
}

#[derive(Debug)]
struct MockState {
    available: bool,
    calls: Vec<Vec<String>>,
    queued: VecDeque<Result<String, String>>,
    prefix_rules: Vec<(Vec<String>, Result<String, String>)>,
    default_response: Result<String, String>,
}

/// Deterministic, scriptable mock implementation of [`TmuxRunner`] for offline tests.
///
/// Clones share the same underlying state (`Arc<Mutex<...>>`) so callers can
/// inspect recorded invocations after moving a clone into a controller or MCP server.
#[derive(Debug, Clone)]
pub struct MockTmuxRunner {
    state: Arc<Mutex<MockState>>,
}

impl Default for MockTmuxRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl MockTmuxRunner {
    /// Create a new available mock runner whose default fallback response is `Ok("")`.
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(MockState {
                available: true,
                calls: Vec::new(),
                queued: VecDeque::new(),
                prefix_rules: Vec::new(),
                default_response: Ok(String::new()),
            })),
        }
    }

    /// Configure whether `is_available()` returns `true` (and whether `run()` succeeds).
    pub fn with_available(self, available: bool) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.available = available;
        }
        self
    }

    /// Set the fallback response returned when no queued or prefix rule matches.
    pub fn with_default_response(self, response: Result<String, String>) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.default_response = response;
        }
        self
    }

    /// Enqueue a one-shot `Ok` response consumed in FIFO order.
    pub fn push_ok(&self, stdout: impl Into<String>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.queued.push_back(Ok(stdout.into()));
        }
    }

    /// Enqueue a one-shot `Err` response consumed in FIFO order.
    pub fn push_err(&self, err: impl Into<String>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.queued.push_back(Err(err.into()));
        }
    }

    /// Register a reusable response matched when `args` starts with `prefix`.
    ///
    /// When multiple prefix rules match, the longest prefix wins (tie-breaking by
    /// most recently registered rule).
    pub fn on_prefix<I, S>(&self, prefix: I, response: Result<String, String>)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let pat: Vec<String> = prefix.into_iter().map(Into::into).collect();
        if let Ok(mut guard) = self.state.lock() {
            guard.prefix_rules.push((pat, response));
        }
    }

    /// Register a reusable response matched on the tmux subcommand name (e.g. `"list-sessions"`).
    pub fn on_subcommand(&self, subcommand: impl Into<String>, response: Result<String, String>) {
        self.on_prefix([subcommand.into()], response);
    }

    /// Return a snapshot of every argument vector passed to `run()`.
    pub fn recorded_calls(&self) -> Vec<Vec<String>> {
        self.state
            .lock()
            .map(|guard| guard.calls.clone())
            .unwrap_or_default()
    }

    /// Clear recorded calls without altering scripted rules.
    pub fn clear_calls(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.calls.clear();
        }
    }
}

impl TmuxRunner for MockTmuxRunner {
    fn run(&self, args: &[String]) -> Result<String, String> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| "mock runner mutex poisoned".to_string())?;
        guard.calls.push(args.to_vec());

        if !guard.available {
            return Err(TMUX_NOT_FOUND_MSG.to_string());
        }

        if let Some(resp) = guard.queued.pop_front() {
            return resp;
        }

        // Longest matching prefix wins; later registration breaks ties.
        let mut best: Option<(usize, Result<String, String>)> = None;
        for (prefix, resp) in &guard.prefix_rules {
            if args.len() >= prefix.len() && args[..prefix.len()] == prefix[..] {
                let replace = match &best {
                    None => true,
                    Some((best_len, _)) => prefix.len() >= *best_len,
                };
                if replace {
                    best = Some((prefix.len(), resp.clone()));
                }
            }
        }
        if let Some((_, resp)) = best {
            return resp;
        }

        guard.default_response.clone()
    }

    fn is_available(&self) -> bool {
        self.state
            .lock()
            .map(|guard| guard.available)
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn read_bounded_enforces_exact_cap_and_flags_truncation() {
        let exact = Cursor::new(b"abcdef");
        let (buf, trunc) = read_bounded(exact, 6).unwrap();
        assert_eq!(buf, b"abcdef");
        assert!(!trunc);

        let over = Cursor::new(b"abcdefg");
        let (buf, trunc) = read_bounded(over, 6).unwrap();
        assert_eq!(buf, b"abcdef");
        assert!(trunc);
    }

    #[test]
    fn system_runner_reports_clean_error_when_binary_missing() {
        let runner = SystemTmuxRunner::with_binary("agentmux-nonexistent-tmux-binary-xyz");
        assert!(!runner.is_available());
        let err = runner.run(&["-V".to_string()]).unwrap_err();
        assert!(err.contains("tmux binary not found"));
    }

    #[test]
    fn system_runner_rejects_nul_byte_in_args() {
        let runner = SystemTmuxRunner::new();
        let err = runner
            .run(&["list-sessions\0evil".to_string()])
            .unwrap_err();
        assert!(err.contains("NUL byte"));
    }

    #[test]
    fn mock_runner_supports_queue_prefix_priority_and_recording() {
        let mock = MockTmuxRunner::new();
        mock.on_subcommand("capture-pane", Ok("generic".to_string()));
        mock.on_prefix(
            ["capture-pane", "-p", "-t", "dev:0.1"],
            Ok("specific".to_string()),
        );
        mock.push_ok("first-queued");

        let r1 = mock.run(&["list-sessions".to_string()]).unwrap();
        assert_eq!(r1, "first-queued");

        let r2 = mock
            .run(&[
                "capture-pane".to_string(),
                "-p".to_string(),
                "-t".to_string(),
                "dev:0.1".to_string(),
            ])
            .unwrap();
        assert_eq!(r2, "specific");

        let r3 = mock
            .run(&[
                "capture-pane".to_string(),
                "-p".to_string(),
                "-t".to_string(),
                "dev:0.0".to_string(),
            ])
            .unwrap();
        assert_eq!(r3, "generic");

        assert_eq!(mock.recorded_calls().len(), 3);
    }
}
