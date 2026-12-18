//! Cross-platform sandboxed command execution with environment isolation, timeouts,
//! cancellation, and optional Linux namespace / cgroups v2 confinement.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{ExitStatus, Stdio};
use std::time::{Duration, Instant};

use dvalin_core::DvalinError;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tokio::sync::watch;

/// Canonical result alias for sandbox and worker pool operations.
pub type Result<T> = std::result::Result<T, WorkerError>;

/// Default wall-clock command timeout used by [`SandboxConfig::default`].
pub const DEFAULT_SANDBOX_TIMEOUT: Duration = Duration::from_secs(60);

/// Default per-stream (`stdout` / `stderr`) byte capture cap (`16 MiB`).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

const POST_KILL_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
const POST_KILL_WAIT_TIMEOUT: Duration = Duration::from_secs(2);

/// Structured errors returned by sandbox execution and warm `CoW` worker pools.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum WorkerError {
    /// Command invocation or environment specification was empty or malformed.
    #[error("invalid command specification: {0}")]
    InvalidCommand(String),

    /// Worker pool or sandbox configuration was invalid.
    #[error("invalid worker configuration: {0}")]
    InvalidConfig(String),

    /// Sandbox isolation setup (e.g., namespace or cgroup configuration) failed.
    #[error("sandbox setup failed: {0}")]
    SandboxSetup(String),

    /// Spawning the sandboxed child process failed.
    #[error("failed to spawn command `{program}`: {source}")]
    Spawn {
        /// Executable program name or path.
        program: String,
        /// Underlying OS process creation error.
        #[source]
        source: std::io::Error,
    },

    /// Process stream reading or waiting failed.
    #[error("sandbox process I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Command exceeded its configured execution timeout.
    #[error("command `{program}` timed out after {timeout_ms} ms")]
    TimedOut {
        /// Executable program name or path.
        program: String,
        /// Configured timeout duration in milliseconds.
        timeout_ms: u64,
    },

    /// Job or command execution was cancelled.
    #[error("worker operation cancelled: {0}")]
    Cancelled(String),

    /// Materializing or leasing the temporary Copy-on-Write workspace failed.
    #[error("workspace lease/materialization failed for `{workspace_id}`: {source}")]
    WorkspaceLease {
        /// Ephemeral workspace identifier.
        workspace_id: String,
        /// Underlying workspace or CAS error.
        #[source]
        source: DvalinError,
    },

    /// Destroying the temporary Copy-on-Write workspace failed.
    #[error("workspace cleanup failed for `{workspace_id}`: {source}")]
    WorkspaceCleanup {
        /// Ephemeral workspace identifier.
        workspace_id: String,
        /// Underlying workspace cleanup error.
        #[source]
        source: DvalinError,
    },

    /// Storing or fetching blobs or trees in the Content-Addressed Store failed.
    #[error("CAS error: {0}")]
    Cas(#[from] DvalinError),

    /// Recording or capturing outputs into the Action Cache failed.
    #[error("action cache error: {0}")]
    ActionCache(#[from] crate::action_cache::ActionCacheError),

    /// Internal worker task or event channel failed.
    #[error("worker channel/task error: {0}")]
    Channel(String),

    /// Worker pool is shutting down and no longer accepts new jobs.
    #[error("worker pool is shutting down")]
    ShuttingDown,
}

/// Process isolation strategy requested or observed for a sandboxed command.
///
/// # Examples
///
/// ```
/// use dvalin_forge::sandbox::SandboxIsolation;
///
/// let default_iso = SandboxIsolation::platform_default();
/// assert_eq!(default_iso, SandboxIsolation::default());
/// ```
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxIsolation {
    /// Host subprocess with cleared environment and isolated working directory.
    HostProcess,
    /// Linux `unshare` user/PID/IPC/UTS/net namespace + optional `cgroups v2` limits.
    ///
    /// Automatically falls back to [`SandboxIsolation::HostProcess`] when unprivileged or on
    /// non-Linux hosts.
    LinuxNamespaceCgroup,
    /// `macOS` isolated subprocess in its own process group with cleared environment.
    ///
    /// Falls back to [`SandboxIsolation::HostProcess`] on non-`macOS` hosts.
    MacOsIsolatedSubprocess,
}

impl SandboxIsolation {
    /// Returns the default isolation strategy for the current target operating system.
    #[must_use]
    pub const fn platform_default() -> Self {
        if cfg!(target_os = "linux") {
            Self::LinuxNamespaceCgroup
        } else if cfg!(target_os = "macos") {
            Self::MacOsIsolatedSubprocess
        } else {
            Self::HostProcess
        }
    }
}

impl Default for SandboxIsolation {
    fn default() -> Self {
        Self::platform_default()
    }
}

/// Resource, timeout, environment, and isolation configuration for [`SandboxRunner`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxConfig {
    /// Maximum wall-clock execution duration before the child process is killed.
    pub timeout: Duration,
    /// Host environment variable names explicitly permitted to pass through into the child.
    pub env_allowlist: Vec<String>,
    /// Explicit key-value environment variables injected into the child (overrides `env_allowlist`).
    pub extra_env: BTreeMap<String, String>,
    /// Optional memory cap in bytes (enforced via `cgroups v2` `memory.max` on Linux when available).
    pub max_memory_bytes: Option<u64>,
    /// Optional CPU quota as a percentage of one core (e.g., `100` = 1 core, `200` = 2 cores).
    pub cpu_quota_percent: Option<u32>,
    /// Requested sandbox isolation mode.
    pub isolation: SandboxIsolation,
    /// When `true`, forbids silent fallback to [`SandboxIsolation::HostProcess`] if namespace or
    /// `cgroups v2` confinement fails.
    #[serde(default)]
    pub require_isolation: bool,
    /// Optional operator-enforced environment allowlist ceiling intersected with per-job
    /// allowlists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_ceiling_allowlist: Option<Vec<String>>,
}

impl SandboxConfig {
    /// Creates a [`SandboxConfig`] with the given `timeout`, empty environment allowlist, and
    /// [`SandboxIsolation::platform_default`].
    #[must_use]
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            env_allowlist: Vec::new(),
            extra_env: BTreeMap::new(),
            max_memory_bytes: None,
            cpu_quota_percent: None,
            isolation: SandboxIsolation::platform_default(),
            require_isolation: false,
            env_ceiling_allowlist: None,
        }
    }

    /// Sets the command execution timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the list of host environment variable names allowed into the sandbox.
    #[must_use]
    pub fn with_env_allowlist(mut self, allowlist: Vec<String>) -> Self {
        self.env_allowlist = allowlist;
        self
    }

    /// Sets explicit child environment variable overrides.
    #[must_use]
    pub fn with_extra_env(mut self, extra_env: BTreeMap<String, String>) -> Self {
        self.extra_env = extra_env;
        self
    }

    /// Sets the optional memory limit in bytes.
    #[must_use]
    pub const fn with_max_memory_bytes(mut self, max_memory_bytes: Option<u64>) -> Self {
        self.max_memory_bytes = max_memory_bytes;
        self
    }

    /// Sets the optional CPU quota percentage (`100` = 100% of one CPU core).
    #[must_use]
    pub const fn with_cpu_quota_percent(mut self, cpu_quota_percent: Option<u32>) -> Self {
        self.cpu_quota_percent = cpu_quota_percent;
        self
    }

    /// Sets the requested sandbox isolation strategy.
    #[must_use]
    pub const fn with_isolation(mut self, isolation: SandboxIsolation) -> Self {
        self.isolation = isolation;
        self
    }

    /// Controls whether isolation setup failures fail closed instead of falling back to
    /// [`SandboxIsolation::HostProcess`].
    #[must_use]
    pub const fn with_require_isolation(mut self, require_isolation: bool) -> Self {
        self.require_isolation = require_isolation;
        self
    }

    /// Sets an operator-enforced environment allowlist ceiling intersected with job allowlists.
    #[must_use]
    pub fn with_env_ceiling_allowlist(mut self, ceiling: Option<Vec<String>>) -> Self {
        self.env_ceiling_allowlist = ceiling;
        self
    }
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self::new(DEFAULT_SANDBOX_TIMEOUT)
    }
}

/// Complete command specification executed by [`SandboxRunner`].
///
/// # Examples
///
/// ```
/// use dvalin_forge::sandbox::{SandboxCommandSpec, SandboxConfig};
///
/// let spec = SandboxCommandSpec::from_argv(
///     &["/bin/echo".to_owned(), "hello".to_owned()],
///     ".",
///     SandboxConfig::default(),
/// )?;
/// assert_eq!(spec.program, "/bin/echo");
/// assert_eq!(spec.args, vec!["hello"]);
/// # Ok::<(), dvalin_forge::sandbox::WorkerError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxCommandSpec {
    /// Executable program name or path.
    pub program: String,
    /// Arguments passed to `program`.
    pub args: Vec<String>,
    /// Working directory inside which the child executes.
    pub working_dir: PathBuf,
    /// Sandbox isolation, timeout, resource, and environment configuration.
    pub config: SandboxConfig,
}

impl SandboxCommandSpec {
    /// Creates a [`SandboxCommandSpec`] with empty argument list and [`SandboxConfig::default`].
    #[must_use]
    pub fn new(program: impl Into<String>, working_dir: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            working_dir: working_dir.into(),
            config: SandboxConfig::default(),
        }
    }

    /// Builds a [`SandboxCommandSpec`] from a non-empty `argv` slice (`argv[0]` is the program).
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::InvalidCommand`] if `argv` is empty or `argv[0]` is empty.
    pub fn from_argv(
        argv: &[String],
        working_dir: impl Into<PathBuf>,
        config: SandboxConfig,
    ) -> Result<Self> {
        let Some((program, tail_args)) = argv.split_first() else {
            return Err(WorkerError::InvalidCommand(
                "command argv must not be empty".to_owned(),
            ));
        };
        if program.is_empty() {
            return Err(WorkerError::InvalidCommand(
                "command program name must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            program: program.clone(),
            args: tail_args.to_vec(),
            working_dir: working_dir.into(),
            config,
        })
    }

    /// Replaces the command arguments.
    #[must_use]
    pub fn with_args(mut self, args: Vec<String>) -> Self {
        self.args = args;
        self
    }

    /// Replaces the sandbox configuration.
    #[must_use]
    pub fn with_config(mut self, config: SandboxConfig) -> Self {
        self.config = config;
        self
    }
}

/// Output and lifecycle telemetry captured from a [`SandboxRunner`] invocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxOutput {
    /// Child process exit status code, or `None` if terminated by signal.
    pub exit_code: Option<i32>,
    /// Captured standard output bytes.
    pub stdout: Vec<u8>,
    /// Captured standard error bytes.
    pub stderr: Vec<u8>,
    /// `true` if the command was terminated because it exceeded `timeout`.
    pub timed_out: bool,
    /// `true` if the command was terminated due to cancellation.
    pub cancelled: bool,
    /// Elapsed wall-clock execution duration in milliseconds.
    pub duration_ms: u64,
    /// Effective isolation strategy used after any platform or privilege fallback.
    pub isolation_used: SandboxIsolation,
}

impl SandboxOutput {
    /// Returns `true` when the command exited cleanly with status `0` and was neither timed out
    /// nor cancelled.
    #[must_use]
    pub const fn succeeded(&self) -> bool {
        matches!(self.exit_code, Some(0)) && !self.timed_out && !self.cancelled
    }
}

/// Controller half of a cooperative cancellation channel backed by [`tokio::sync::watch`].
#[derive(Clone, Debug)]
pub struct CancelController {
    tx: watch::Sender<bool>,
}

/// Cloneable read-only cancellation token observed by [`SandboxRunner`] and
/// [`WarmWorkerPool`](crate::worker::WarmWorkerPool).
#[derive(Clone, Debug)]
pub struct CancelToken {
    rx: watch::Receiver<bool>,
}

impl CancelController {
    /// Creates a new uncancelled [`CancelController`].
    #[must_use]
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self { tx }
    }

    /// Creates a linked `(CancelController, CancelToken)` pair.
    #[must_use]
    pub fn pair() -> (Self, CancelToken) {
        let controller = Self::new();
        let token = controller.token();
        (controller, token)
    }

    /// Returns a [`CancelToken`] linked to this controller.
    #[must_use]
    pub fn token(&self) -> CancelToken {
        CancelToken {
            rx: self.tx.subscribe(),
        }
    }

    /// Signals cancellation to all associated [`CancelToken`] subscribers.
    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }

    /// Returns `true` if cancellation has already been signalled.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.tx.borrow()
    }
}

impl Default for CancelController {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelToken {
    /// Returns `true` if cancellation has been signalled.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    /// Suspends until cancellation is signalled.
    ///
    /// If the owning [`CancelController`] is dropped without calling [`CancelController::cancel`],
    /// this future stays pending forever rather than firing spuriously.
    pub async fn cancelled(&mut self) {
        loop {
            if *self.rx.borrow_and_update() {
                return;
            }
            if self.rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

/// Cross-platform asynchronous sandboxed command runner.
#[derive(Clone, Debug)]
pub struct SandboxRunner {
    max_output_bytes: Option<usize>,
}

impl SandboxRunner {
    /// Creates a [`SandboxRunner`] with [`DEFAULT_MAX_OUTPUT_BYTES`] (`16 MiB`) per stream.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_output_bytes: Some(DEFAULT_MAX_OUTPUT_BYTES),
        }
    }

    /// Sets the per-stream (`stdout` and `stderr`) capture cap in bytes (`None` for unbounded).
    ///
    /// Bytes beyond the limit are drained cleanly to `EOF` so child processes never block on full
    /// pipe buffers.
    #[must_use]
    pub const fn with_max_output_bytes(mut self, max_output_bytes: Option<usize>) -> Self {
        self.max_output_bytes = max_output_bytes;
        self
    }

    /// Returns the configured per-stream byte capture limit, if any.
    #[must_use]
    pub const fn max_output_bytes(&self) -> Option<usize> {
        self.max_output_bytes
    }

    /// Executes `spec` in an isolated subprocess without an external cancellation token.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::InvalidCommand`] if `program` is empty,
    /// [`WorkerError::SandboxSetup`] if `working_dir` does not exist or environment keys are invalid,
    /// [`WorkerError::Spawn`] if spawning fails, or [`WorkerError::Io`] on stream I/O failure.
    pub async fn run(&self, spec: &SandboxCommandSpec) -> Result<SandboxOutput> {
        self.run_with_cancellations(spec, None, None).await
    }

    /// Executes `spec` in an isolated subprocess, terminating early if `cancel` is signalled.
    ///
    /// # Errors
    ///
    /// Returns [`WorkerError::InvalidCommand`] if `program` is empty,
    /// [`WorkerError::SandboxSetup`] if `working_dir` or environment validation fails,
    /// [`WorkerError::Spawn`] if spawning fails, or [`WorkerError::Io`] on stream I/O failure.
    pub async fn run_cancellable(
        &self,
        spec: &SandboxCommandSpec,
        cancel: Option<&CancelToken>,
    ) -> Result<SandboxOutput> {
        self.run_with_cancellations(spec, cancel, None).await
    }

    pub(crate) async fn run_with_cancellations(
        &self,
        spec: &SandboxCommandSpec,
        job_cancel: Option<&CancelToken>,
        pool_cancel: Option<&CancelToken>,
    ) -> Result<SandboxOutput> {
        validate_command_spec(spec)?;
        let sanitized_env = build_sanitized_env(&spec.config)?;

        let (mut cmd, isolation_used, linux_cgroup) =
            prepare_platform_command(spec, &sanitized_env)?;

        if job_cancel.is_some_and(CancelToken::is_cancelled)
            || pool_cancel.is_some_and(CancelToken::is_cancelled)
        {
            return Ok(SandboxOutput {
                exit_code: None,
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: true,
                duration_ms: 0,
                isolation_used,
            });
        }

        let start = Instant::now();
        let mut child = cmd.spawn().map_err(|source| WorkerError::Spawn {
            program: spec.program.clone(),
            source,
        })?;
        let child_pid = child.id();

        #[cfg(target_os = "linux")]
        let isolation_used = match attach_linux_cgroup(
            linux_cgroup.as_ref(),
            child_pid,
            isolation_used,
            spec.config.require_isolation,
        ) {
            Ok(iso) => iso,
            Err(err) => {
                let _ = terminate_and_reap(&mut child, child_pid).await;
                return Err(err);
            }
        };
        #[cfg(not(target_os = "linux"))]
        let _ = &linux_cgroup;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let max_bytes = self.max_output_bytes;

        let stdout_task =
            tokio::spawn(async move { read_bounded_pipe(stdout_pipe, max_bytes).await });
        let stderr_task =
            tokio::spawn(async move { read_bounded_pipe(stderr_pipe, max_bytes).await });

        let mut job_cancel_owned = job_cancel.cloned();
        let mut pool_cancel_owned = pool_cancel.cloned();

        let wait_outcome = wait_child_or_abort(
            &mut child,
            spec.config.timeout,
            job_cancel_owned.as_mut(),
            pool_cancel_owned.as_mut(),
        )
        .await;

        let (exit_status, timed_out, cancelled) = match wait_outcome {
            WaitOutcome::Exited(res) => (Some(res?), false, false),
            WaitOutcome::TimedOut => {
                let status = terminate_and_reap(&mut child, child_pid).await;
                (status, true, false)
            }
            WaitOutcome::Cancelled => {
                let status = terminate_and_reap(&mut child, child_pid).await;
                (status, false, true)
            }
        };

        let bounded_drain = timed_out || cancelled;
        let stdout = collect_pipe_task(stdout_task, bounded_drain).await?;
        let stderr = collect_pipe_task(stderr_task, bounded_drain).await?;

        let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(SandboxOutput {
            exit_code: exit_status.and_then(|status| status.code()),
            stdout,
            stderr,
            timed_out,
            cancelled,
            duration_ms,
            isolation_used,
        })
    }
}

impl Default for SandboxRunner {
    fn default() -> Self {
        Self::new()
    }
}

enum WaitOutcome {
    Exited(std::io::Result<ExitStatus>),
    TimedOut,
    Cancelled,
}

async fn wait_opt_cancel(token: Option<&mut CancelToken>) {
    match token {
        Some(tok) => tok.cancelled().await,
        None => std::future::pending::<()>().await,
    }
}

async fn wait_child_or_abort(
    child: &mut Child,
    timeout: Duration,
    job_cancel: Option<&mut CancelToken>,
    pool_cancel: Option<&mut CancelToken>,
) -> WaitOutcome {
    let sleep = tokio::time::sleep(timeout);
    tokio::pin!(sleep);

    tokio::select! {
        res = child.wait() => WaitOutcome::Exited(res),
        () = &mut sleep => WaitOutcome::TimedOut,
        () = wait_opt_cancel(job_cancel) => WaitOutcome::Cancelled,
        () = wait_opt_cancel(pool_cancel) => WaitOutcome::Cancelled,
    }
}

async fn terminate_and_reap(child: &mut Child, child_pid: Option<u32>) -> Option<ExitStatus> {
    if let Ok(Some(status)) = child.try_wait() {
        return Some(status);
    }

    #[cfg(unix)]
    if let Some(pid) = child_pid {
        kill_process_group_best_effort(pid).await;
    }
    #[cfg(not(unix))]
    let _ = child_pid;

    let _ = child.start_kill();
    match tokio::time::timeout(POST_KILL_WAIT_TIMEOUT, child.wait()).await {
        Ok(Ok(status)) => Some(status),
        Ok(Err(err)) => {
            tracing::debug!(error = %err, "failed waiting on killed sandbox child");
            None
        }
        Err(_) => {
            tracing::warn!("timed out reaping killed sandbox child process");
            None
        }
    }
}

#[cfg(unix)]
async fn kill_process_group_best_effort(pgid: u32) {
    if pgid <= 1 {
        return;
    }
    let pgid_arg = format!("-{pgid}");
    for kill_bin in ["/bin/kill", "/usr/bin/kill"] {
        if std::path::Path::new(kill_bin).is_file() {
            // Pass `--` before `-<pgid>`: procps-ng `kill` otherwise parses `-1234` as `-1`
            // (`kill(-1, SIGKILL)`), killing every process owned by the current user.
            let _ = Command::new(kill_bin)
                .args(["-s", "KILL", "--", &pgid_arg])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
            return;
        }
    }
}

async fn collect_pipe_task(
    mut handle: tokio::task::JoinHandle<std::io::Result<Vec<u8>>>,
    bounded_drain: bool,
) -> Result<Vec<u8>> {
    if bounded_drain {
        if let Ok(join_res) = tokio::time::timeout(POST_KILL_DRAIN_TIMEOUT, &mut handle).await {
            let io_res = join_res
                .map_err(|err| WorkerError::Channel(format!("pipe reader task failed: {err}")))?;
            Ok(io_res?)
        } else {
            handle.abort();
            Ok(Vec::new())
        }
    } else {
        let io_res = handle
            .await
            .map_err(|err| WorkerError::Channel(format!("pipe reader task failed: {err}")))?;
        Ok(io_res?)
    }
}

async fn read_bounded_pipe<R>(pipe: Option<R>, max_bytes: Option<usize>) -> std::io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let Some(mut reader) = pipe else {
        return Ok(Vec::new());
    };
    let mut captured = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        match max_bytes {
            Some(limit) => {
                let remaining = limit.saturating_sub(captured.len());
                if remaining > 0 {
                    let take = remaining.min(n);
                    captured.extend_from_slice(&buf[..take]);
                }
            }
            None => captured.extend_from_slice(&buf[..n]),
        }
    }
    Ok(captured)
}

fn validate_command_spec(spec: &SandboxCommandSpec) -> Result<()> {
    if spec.program.is_empty() {
        return Err(WorkerError::InvalidCommand(
            "command program must not be empty".to_owned(),
        ));
    }
    if spec.program.contains('\0') || spec.args.iter().any(|arg| arg.contains('\0')) {
        return Err(WorkerError::InvalidCommand(
            "command program and args must not contain NUL bytes".to_owned(),
        ));
    }
    if !spec.working_dir.is_dir() {
        return Err(WorkerError::SandboxSetup(format!(
            "working directory `{}` does not exist or is not a directory",
            spec.working_dir.display()
        )));
    }
    Ok(())
}

fn validate_env_key(key: &str) -> Result<()> {
    if key.is_empty() || key.contains('=') || key.contains('\0') {
        return Err(WorkerError::SandboxSetup(format!(
            "invalid environment variable key `{key}`"
        )));
    }
    Ok(())
}

/// Builds the sanitized child environment from `config.env_allowlist` and `config.extra_env`.
///
/// Only host variables explicitly listed in `config.env_allowlist` or keys in `config.extra_env`
/// are included (`extra_env` overrides `env_allowlist`).
pub(crate) fn build_sanitized_env(config: &SandboxConfig) -> Result<BTreeMap<OsString, OsString>> {
    let mut env = BTreeMap::new();
    let mut seen_allowlist = BTreeSet::new();

    for key in &config.env_allowlist {
        validate_env_key(key)?;
        if seen_allowlist.insert(key.as_str())
            && let Some(val) = std::env::var_os(key)
        {
            env.insert(OsString::from(key), val);
        }
    }

    for (key, val) in &config.extra_env {
        validate_env_key(key)?;
        if val.contains('\0') {
            return Err(WorkerError::SandboxSetup(format!(
                "environment variable `{key}` contains NUL byte"
            )));
        }
        env.insert(OsString::from(key), OsString::from(val));
    }

    Ok(env)
}

fn build_base_command(
    program: &str,
    args: &[String],
    working_dir: &std::path::Path,
    sanitized_env: &BTreeMap<OsString, OsString>,
) -> Command {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(working_dir)
        .env_clear()
        .envs(sanitized_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(unix)]
    cmd.process_group(0);

    cmd
}

#[cfg(target_os = "linux")]
struct LinuxCgroupGuard {
    dir: PathBuf,
}

#[cfg(target_os = "linux")]
impl Drop for LinuxCgroupGuard {
    fn drop(&mut self) {
        if std::fs::remove_dir(&self.dir).is_err() {
            let _ = std::fs::write(self.dir.join("cgroup.kill"), "1");
            let _ = std::fs::remove_dir(&self.dir);
        }
    }
}

#[cfg(not(target_os = "linux"))]
struct LinuxCgroupGuard;

#[cfg(not(target_os = "linux"))]
fn prepare_platform_command(
    spec: &SandboxCommandSpec,
    sanitized_env: &BTreeMap<OsString, OsString>,
) -> Result<(Command, SandboxIsolation, Option<LinuxCgroupGuard>)> {
    let isolation_used = match spec.config.isolation {
        SandboxIsolation::HostProcess => {
            if spec.config.require_isolation {
                return Err(WorkerError::SandboxSetup(
                    "host_process isolation cannot satisfy require_isolation=true".to_owned(),
                ));
            }
            SandboxIsolation::HostProcess
        }
        SandboxIsolation::LinuxNamespaceCgroup => {
            if spec.config.require_isolation {
                return Err(WorkerError::SandboxSetup(
                    "LinuxNamespaceCgroup isolation requires a Linux host".to_owned(),
                ));
            }
            if cfg!(target_os = "macos") {
                SandboxIsolation::MacOsIsolatedSubprocess
            } else {
                SandboxIsolation::HostProcess
            }
        }
        SandboxIsolation::MacOsIsolatedSubprocess => {
            if cfg!(target_os = "macos") {
                SandboxIsolation::MacOsIsolatedSubprocess
            } else if spec.config.require_isolation {
                return Err(WorkerError::SandboxSetup(
                    "MacOsIsolatedSubprocess isolation requires macOS".to_owned(),
                ));
            } else {
                SandboxIsolation::HostProcess
            }
        }
    };

    let cmd = build_base_command(&spec.program, &spec.args, &spec.working_dir, sanitized_env);
    Ok((cmd, isolation_used, None))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LinuxMountTools {
    mount_bin: PathBuf,
    umount_bin: PathBuf,
    pivot_root_bin: PathBuf,
    mkdir_bin: PathBuf,
    rmdir_bin: PathBuf,
    ln_bin: PathBuf,
    readlink_bin: PathBuf,
    staging_dir: PathBuf,
}

#[allow(dead_code)]
fn build_linux_unshare_args(
    program: &str,
    args: &[String],
    canonical_working_dir: &std::path::Path,
    mount_tools: Option<&LinuxMountTools>,
) -> Vec<String> {
    let mut wrapped = vec![
        "--user".to_owned(),
        "--map-root-user".to_owned(),
        "--pid".to_owned(),
        "--fork".to_owned(),
        "--ipc".to_owned(),
        "--uts".to_owned(),
        "--net".to_owned(),
        "--mount".to_owned(),
        "--mount-proc".to_owned(),
        "--kill-child".to_owned(),
        "--".to_owned(),
    ];

    let ws_str = canonical_working_dir.to_string_lossy();
    if let Some(tools) = mount_tools
        && !canonical_working_dir.starts_with(&tools.staging_dir)
    {
        let staging = tools.staging_dir.to_string_lossy();
        let mount_bin = tools.mount_bin.to_string_lossy();
        let umount_bin = tools.umount_bin.to_string_lossy();
        let pivot_bin = tools.pivot_root_bin.to_string_lossy();
        let mkdir_bin = tools.mkdir_bin.to_string_lossy();
        let rmdir_bin = tools.rmdir_bin.to_string_lossy();
        let ln_bin = tools.ln_bin.to_string_lossy();
        let readlink_bin = tools.readlink_bin.to_string_lossy();

        let script = format!(
            "set -eu\n\
             WS=\"$1\"\n\
             shift\n\
             \"{mount_bin}\" --make-rprivate / 2>/dev/null || true\n\
             \"{mount_bin}\" -t tmpfs -o mode=0755 tmpfs \"{staging}\"\n\
             for d in /*; do\n\
               [ -e \"$d\" ] || [ -L \"$d\" ] || continue\n\
               case \"$d\" in\n\
                 \"{staging}\"|/proc|/dev|/tmp) continue ;;\n\
               esac\n\
               if [ -L \"$d\" ]; then\n\
                 target=$(\"{readlink_bin}\" \"$d\")\n\
                 \"{ln_bin}\" -s \"$target\" \"{staging}$d\"\n\
               elif [ -d \"$d\" ]; then\n\
                 \"{mkdir_bin}\" -p \"{staging}$d\"\n\
                 \"{mount_bin}\" --rbind \"$d\" \"{staging}$d\"\n\
               fi\n\
             done\n\
             while IFS=' ' read -r _src tgt _rest; do\n\
               case \"$tgt\" in\n\
                 \"{staging}\"/*)\n\
                   case \"$tgt\" in\n\
                     \"{staging}\"/proc|\"{staging}\"/proc/*|\"{staging}\"/dev|\"{staging}\"/dev/*|\"{staging}\"/tmp|\"{staging}\"/tmp/*) ;;\n\
                     *) \"{mount_bin}\" -o remount,ro,bind \"$tgt\" 2>/dev/null || true ;;\n\
                   esac\n\
                   ;;\n\
               esac\n\
             done < /proc/mounts\n\
             \"{mkdir_bin}\" -p \"{staging}/proc\" \"{staging}/dev\" \"{staging}/tmp\" \"{staging}{staging}\"\n\
             \"{mount_bin}\" --rbind /proc \"{staging}/proc\"\n\
             \"{mount_bin}\" --rbind /dev \"{staging}/dev\"\n\
             \"{mount_bin}\" -t tmpfs -o mode=1777 tmpfs \"{staging}/tmp\"\n\
             \"{mkdir_bin}\" -p \"{staging}$WS\"\n\
             \"{mount_bin}\" --bind \"$WS\" \"{staging}$WS\"\n\
             \"{mkdir_bin}\" -p \"{staging}/.old_root\"\n\
             \"{pivot_bin}\" \"{staging}\" \"{staging}/.old_root\"\n\
             cd \"$WS\"\n\
             \"{umount_bin}\" -l \"/.old_root\"\n\
             \"{rmdir_bin}\" \"/.old_root\"\n\
             \"{mount_bin}\" -o remount,ro / 2>/dev/null || true\n\
             unset PWD OLDPWD\n\
             exec \"$@\""
        );
        wrapped.push("/bin/sh".to_owned());
        wrapped.push("-c".to_owned());
        wrapped.push(script);
        wrapped.push("dvalin-sandbox".to_owned());
        wrapped.push(ws_str.into_owned());
        wrapped.push(program.to_owned());
        wrapped.extend(args.iter().cloned());
    } else {
        wrapped.push(program.to_owned());
        wrapped.extend(args.iter().cloned());
    }

    wrapped
}

#[allow(dead_code)]
fn prepare_linux_cgroup_in(
    cgroup_root: &std::path::Path,
    rel_group: &str,
    config: &SandboxConfig,
    seq: u64,
) -> std::result::Result<Option<PathBuf>, String> {
    if config.max_memory_bytes.is_none() && config.cpu_quota_percent.is_none() {
        return Ok(None);
    }

    let cgroup_v2_controllers = cgroup_root.join("cgroup.controllers");
    if !cgroup_v2_controllers.exists() {
        return Err(format!(
            "cgroups v2 controllers file missing at `{}`",
            cgroup_v2_controllers.display()
        ));
    }

    let rel_trimmed = rel_group.trim().trim_start_matches('/');
    let self_dir = if rel_trimmed.is_empty() {
        cgroup_root.to_path_buf()
    } else {
        cgroup_root.join(rel_trimmed)
    };

    let parent_dir = resolve_or_evacuate_cgroup_parent(cgroup_root, &self_dir)?;
    enable_cgroup_controllers(&parent_dir, config)?;

    let cgroup_dir = parent_dir.join(format!("dvalin-forge-{}-{seq}", std::process::id()));
    std::fs::create_dir(&cgroup_dir).map_err(|err| {
        format!(
            "failed to create cgroup directory `{}`: {err}",
            cgroup_dir.display()
        )
    })?;

    if let Some(mem_bytes) = config.max_memory_bytes
        && let Err(err) = std::fs::write(cgroup_dir.join("memory.max"), mem_bytes.to_string())
    {
        let _ = std::fs::remove_dir(&cgroup_dir);
        return Err(format!(
            "failed to write cgroups v2 memory.max in `{}`: {err}",
            cgroup_dir.display()
        ));
    }

    if let Some(cpu_pct) = config.cpu_quota_percent {
        let quota_us = u64::from(cpu_pct.max(1)).saturating_mul(1_000);
        let cpu_max = format!("{quota_us} 100000");
        if let Err(err) = std::fs::write(cgroup_dir.join("cpu.max"), cpu_max) {
            let _ = std::fs::remove_dir(&cgroup_dir);
            return Err(format!(
                "failed to write cgroups v2 cpu.max in `{}`: {err}",
                cgroup_dir.display()
            ));
        }
    }

    Ok(Some(cgroup_dir))
}

#[allow(dead_code)]
fn resolve_or_evacuate_cgroup_parent(
    cgroup_root: &std::path::Path,
    self_dir: &std::path::Path,
) -> std::result::Result<PathBuf, String> {
    if self_dir == cgroup_root {
        return Ok(self_dir.to_path_buf());
    }

    if self_dir.file_name().and_then(|name| name.to_str()) == Some("dvalin-worker.leaf")
        && let Some(parent) = self_dir.parent()
    {
        return Ok(parent.to_path_buf());
    }

    let procs_path = self_dir.join("cgroup.procs");
    let procs_raw = std::fs::read_to_string(&procs_path).map_err(|err| {
        format!(
            "failed to read cgroups v2 procs at `{}`: {err}",
            procs_path.display()
        )
    })?;
    let active_pids: Vec<&str> = procs_raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();

    if active_pids.is_empty() {
        return Ok(self_dir.to_path_buf());
    }

    // Evacuate internal processes into a dedicated leaf child cgroup to satisfy the cgroups v2
    // "no internal processes" rule before enabling controllers on `self_dir/cgroup.subtree_control`.
    let leaf_dir = self_dir.join("dvalin-worker.leaf");
    if let Err(err) = std::fs::create_dir_all(&leaf_dir) {
        return fallback_sibling_cgroup_parent(
            cgroup_root,
            self_dir,
            &format!(
                "failed creating leaf cgroup `{}`: {err}",
                leaf_dir.display()
            ),
        );
    }

    let leaf_procs = leaf_dir.join("cgroup.procs");
    for pid in active_pids {
        if let Err(err) = std::fs::write(&leaf_procs, pid) {
            return fallback_sibling_cgroup_parent(
                cgroup_root,
                self_dir,
                &format!(
                    "failed moving pid `{pid}` into `{}`: {err}",
                    leaf_procs.display()
                ),
            );
        }
    }

    let remaining = std::fs::read_to_string(&procs_path).unwrap_or_default();
    if remaining.lines().any(|line| !line.trim().is_empty()) {
        return fallback_sibling_cgroup_parent(
            cgroup_root,
            self_dir,
            "parent cgroup.procs remained non-empty after leaf evacuation",
        );
    }

    Ok(self_dir.to_path_buf())
}

#[allow(dead_code)]
fn fallback_sibling_cgroup_parent(
    cgroup_root: &std::path::Path,
    self_dir: &std::path::Path,
    reason: &str,
) -> std::result::Result<PathBuf, String> {
    if let Some(parent) = self_dir.parent()
        && parent != cgroup_root
    {
        let parent_procs = std::fs::read_to_string(parent.join("cgroup.procs")).unwrap_or_default();
        if !parent_procs.lines().any(|line| !line.trim().is_empty()) {
            return Ok(parent.to_path_buf());
        }
    }
    Err(reason.to_owned())
}

#[allow(dead_code)]
fn enable_cgroup_controllers(
    parent_dir: &std::path::Path,
    config: &SandboxConfig,
) -> std::result::Result<(), String> {
    let avail_raw =
        std::fs::read_to_string(parent_dir.join("cgroup.controllers")).map_err(|err| {
            format!(
                "failed to read `{}/cgroup.controllers`: {err}",
                parent_dir.display()
            )
        })?;
    let avail: BTreeSet<&str> = avail_raw.split_whitespace().collect();

    let subtree_path = parent_dir.join("cgroup.subtree_control");
    let enabled_raw = std::fs::read_to_string(&subtree_path).unwrap_or_default();
    let enabled: BTreeSet<&str> = enabled_raw.split_whitespace().collect();

    let mut needed = Vec::new();
    if config.max_memory_bytes.is_some() && !enabled.contains("memory") {
        if !avail.contains("memory") {
            return Err(format!(
                "cgroups v2 `memory` controller is unavailable in `{}`",
                parent_dir.display()
            ));
        }
        needed.push("+memory");
    }
    if config.cpu_quota_percent.is_some() && !enabled.contains("cpu") {
        if !avail.contains("cpu") {
            return Err(format!(
                "cgroups v2 `cpu` controller is unavailable in `{}`",
                parent_dir.display()
            ));
        }
        needed.push("+cpu");
    }

    if !needed.is_empty() {
        let ctrl_line = needed.join(" ");
        std::fs::write(&subtree_path, &ctrl_line).map_err(|err| {
            format!(
                "failed to enable `{ctrl_line}` on `{}`: {err}",
                subtree_path.display()
            )
        })?;
    }

    Ok(())
}

#[cfg(target_os = "linux")]
struct LinuxUnshareInfo {
    unshare_bin: PathBuf,
    mount_tools: Option<LinuxMountTools>,
}

#[cfg(target_os = "linux")]
fn prepare_platform_command(
    spec: &SandboxCommandSpec,
    sanitized_env: &BTreeMap<OsString, OsString>,
) -> Result<(Command, SandboxIsolation, Option<LinuxCgroupGuard>)> {
    if spec.config.isolation != SandboxIsolation::LinuxNamespaceCgroup {
        if spec.config.require_isolation {
            return Err(WorkerError::SandboxSetup(format!(
                "isolation mode {:?} cannot satisfy require_isolation=true on Linux",
                spec.config.isolation
            )));
        }
        let cmd = build_base_command(&spec.program, &spec.args, &spec.working_dir, sanitized_env);
        return Ok((cmd, SandboxIsolation::HostProcess, None));
    }

    let cgroup_guard = try_prepare_linux_cgroup(&spec.config)?;
    if let Some(unshare_info) = detect_linux_unshare() {
        let canonical_ws =
            std::fs::canonicalize(&spec.working_dir).unwrap_or_else(|_| spec.working_dir.clone());
        let wrapped_args = build_linux_unshare_args(
            &spec.program,
            &spec.args,
            &canonical_ws,
            unshare_info.mount_tools.as_ref(),
        );
        let cmd = build_base_command(
            unshare_info.unshare_bin.to_string_lossy().as_ref(),
            &wrapped_args,
            &canonical_ws,
            sanitized_env,
        );
        return Ok((cmd, SandboxIsolation::LinuxNamespaceCgroup, cgroup_guard));
    }

    if spec.config.require_isolation {
        return Err(WorkerError::SandboxSetup(
            "Linux unshare namespace isolation (--user --pid --net --mount --mount-proc --kill-child) is unavailable".to_owned(),
        ));
    }

    tracing::debug!(
        "unprivileged Linux `unshare` namespace unavailable; falling back to isolated host subprocess"
    );
    let cmd = build_base_command(&spec.program, &spec.args, &spec.working_dir, sanitized_env);
    Ok((cmd, SandboxIsolation::HostProcess, cgroup_guard))
}

#[cfg(target_os = "linux")]
fn find_linux_tool(name: &str) -> Option<PathBuf> {
    for dir in ["/bin", "/usr/bin", "/sbin", "/usr/sbin"] {
        let candidate = PathBuf::from(dir).join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn detect_linux_mount_tools(unshare_bin: &std::path::Path) -> Option<LinuxMountTools> {
    let mount_bin = find_linux_tool("mount")?;
    let umount_bin = find_linux_tool("umount")?;
    let pivot_root_bin = find_linux_tool("pivot_root")?;
    let mkdir_bin = find_linux_tool("mkdir")?;
    let rmdir_bin = find_linux_tool("rmdir")?;
    let ln_bin = find_linux_tool("ln")?;
    let readlink_bin = find_linux_tool("readlink")?;
    let staging_dir = ["/mnt", "/media", "/srv"]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.is_dir())?;

    let m = mount_bin.to_string_lossy();
    let probe_script = format!(
        "\"{m}\" --make-rprivate / 2>/dev/null || true; \"{m}\" -t tmpfs -o mode=0755 tmpfs \"{}\"",
        staging_dir.display()
    );
    let ok = std::process::Command::new(unshare_bin)
        .args([
            "--user",
            "--map-root-user",
            "--pid",
            "--fork",
            "--ipc",
            "--uts",
            "--net",
            "--mount",
            "--mount-proc",
            "--kill-child",
            "--",
            "/bin/sh",
            "-c",
            &probe_script,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());

    if ok {
        Some(LinuxMountTools {
            mount_bin,
            umount_bin,
            pivot_root_bin,
            mkdir_bin,
            rmdir_bin,
            ln_bin,
            readlink_bin,
            staging_dir,
        })
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_unshare() -> Option<&'static LinuxUnshareInfo> {
    use std::sync::OnceLock;
    static UNSHARE_INFO: OnceLock<Option<LinuxUnshareInfo>> = OnceLock::new();

    UNSHARE_INFO
        .get_or_init(|| {
            for candidate in ["/usr/bin/unshare", "/bin/unshare"] {
                let path = PathBuf::from(candidate);
                if !path.is_file() {
                    continue;
                }
                let ok = std::process::Command::new(&path)
                    .args([
                        "--user",
                        "--map-root-user",
                        "--pid",
                        "--fork",
                        "--ipc",
                        "--uts",
                        "--net",
                        "--mount",
                        "--mount-proc",
                        "--kill-child",
                        "--",
                        "/bin/sh",
                        "-c",
                        ":",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|status| status.success());
                if ok {
                    let mount_tools = detect_linux_mount_tools(&path);
                    return Some(LinuxUnshareInfo {
                        unshare_bin: path,
                        mount_tools,
                    });
                }
            }
            None
        })
        .as_ref()
}

#[cfg(target_os = "linux")]
fn try_prepare_linux_cgroup(config: &SandboxConfig) -> Result<Option<LinuxCgroupGuard>> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CGROUP_SEQ: AtomicU64 = AtomicU64::new(1);

    if config.max_memory_bytes.is_none() && config.cpu_quota_percent.is_none() {
        return Ok(None);
    }

    let self_cgroup = match std::fs::read_to_string("/proc/self/cgroup") {
        Ok(raw) => raw,
        Err(err) => {
            if config.require_isolation {
                return Err(WorkerError::SandboxSetup(format!(
                    "failed to read /proc/self/cgroup: {err}"
                )));
            }
            return Ok(None);
        }
    };
    let Some(rel_group) = self_cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(|s| s.trim().trim_start_matches('/'))
    else {
        if config.require_isolation {
            return Err(WorkerError::SandboxSetup(
                "missing cgroups v2 `0::` entry in /proc/self/cgroup".to_owned(),
            ));
        }
        return Ok(None);
    };

    let seq = CGROUP_SEQ.fetch_add(1, Ordering::Relaxed);
    match prepare_linux_cgroup_in(
        std::path::Path::new("/sys/fs/cgroup"),
        rel_group,
        config,
        seq,
    ) {
        Ok(Some(dir)) => Ok(Some(LinuxCgroupGuard { dir })),
        Ok(None) => Ok(None),
        Err(reason) => {
            if config.require_isolation {
                Err(WorkerError::SandboxSetup(reason))
            } else {
                tracing::debug!(reason = %reason, "cgroups v2 unavailable; continuing without cgroup limits");
                Ok(None)
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn attach_linux_cgroup(
    guard: Option<&LinuxCgroupGuard>,
    child_pid: Option<u32>,
    isolation_used: SandboxIsolation,
    require_isolation: bool,
) -> Result<SandboxIsolation> {
    let (Some(cg), Some(pid)) = (guard, child_pid) else {
        return Ok(isolation_used);
    };
    match std::fs::write(cg.dir.join("cgroup.procs"), pid.to_string()) {
        Ok(()) => Ok(SandboxIsolation::LinuxNamespaceCgroup),
        Err(err) => {
            if require_isolation {
                Err(WorkerError::SandboxSetup(format!(
                    "failed to attach child pid `{pid}` to cgroup.procs at `{}`: {err}",
                    cg.dir.display()
                )))
            } else {
                tracing::debug!("failed to attach child pid `{pid}` to cgroup.procs: {err}");
                Ok(isolation_used)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn sanitized_env_blocks_unallowlisted_host_vars_and_applies_overrides() -> TestResult {
        let mut config = SandboxConfig::default()
            .with_env_allowlist(vec!["PATH".to_owned(), "DVALIN_NONEXISTENT_XYZ".to_owned()])
            .with_extra_env(BTreeMap::from([
                ("EXPLICIT_ONLY".to_owned(), "hello".to_owned()),
                ("PATH".to_owned(), "/custom/bin".to_owned()),
            ]));

        let env = build_sanitized_env(&config)?;
        assert_eq!(
            env.get(&OsString::from("EXPLICIT_ONLY")),
            Some(&OsString::from("hello"))
        );
        assert_eq!(
            env.get(&OsString::from("PATH")),
            Some(&OsString::from("/custom/bin"))
        );
        assert!(!env.contains_key(&OsString::from("HOME")));
        assert!(!env.contains_key(&OsString::from("USER")));

        config
            .extra_env
            .insert("BAD=KEY".to_owned(), "v".to_owned());
        assert!(matches!(
            build_sanitized_env(&config),
            Err(WorkerError::SandboxSetup(_))
        ));
        Ok(())
    }

    #[test]
    fn from_argv_rejects_empty_and_preserves_args() -> TestResult {
        assert!(matches!(
            SandboxCommandSpec::from_argv(&[], "/tmp", SandboxConfig::default()),
            Err(WorkerError::InvalidCommand(_))
        ));
        assert!(matches!(
            SandboxCommandSpec::from_argv(&[String::new()], "/tmp", SandboxConfig::default()),
            Err(WorkerError::InvalidCommand(_))
        ));

        let spec = SandboxCommandSpec::from_argv(
            &["/bin/echo".to_owned(), "one".to_owned(), "two".to_owned()],
            "/tmp",
            SandboxConfig::default(),
        )?;
        assert_eq!(spec.program, "/bin/echo");
        assert_eq!(spec.args, vec!["one", "two"]);
        Ok(())
    }

    #[tokio::test]
    async fn runner_captures_bounded_output_and_enforces_timeout() -> TestResult {
        let dir = tempfile::tempdir()?;
        let runner = SandboxRunner::new().with_max_output_bytes(Some(16));
        let spec = SandboxCommandSpec::new("/bin/sh", dir.path())
            .with_args(vec![
                "-c".to_owned(),
                "printf '0123456789abcdefghijklmnopqrstuvwxyz'; printf 'err0123456789abcdef' >&2"
                    .to_owned(),
            ])
            .with_config(SandboxConfig::new(Duration::from_secs(5)));

        let out = runner.run(&spec).await?;
        assert!(out.succeeded());
        assert_eq!(out.stdout, b"0123456789abcdef");
        assert_eq!(out.stderr, b"err0123456789abc");

        let slow_spec = SandboxCommandSpec::new("/bin/sleep", dir.path())
            .with_args(vec!["30".to_owned()])
            .with_config(SandboxConfig::new(Duration::from_millis(80)));
        let slow_out = runner.run(&slow_spec).await?;
        assert!(slow_out.timed_out);
        assert!(!slow_out.cancelled);
        assert!(!slow_out.succeeded());
        Ok(())
    }

    #[tokio::test]
    async fn runner_cancellation_token_does_not_fire_when_controller_dropped() -> TestResult {
        let dir = tempfile::tempdir()?;
        let controller = CancelController::new();
        let token = controller.token();
        drop(controller);

        let runner = SandboxRunner::new();
        let spec = SandboxCommandSpec::new("/bin/sh", dir.path())
            .with_args(vec!["-c".to_owned(), "echo alive".to_owned()])
            .with_config(SandboxConfig::new(Duration::from_secs(5)));

        let out = runner.run_cancellable(&spec, Some(&token)).await?;
        assert!(out.succeeded());
        assert_eq!(out.stdout, b"alive\n");
        Ok(())
    }

    #[tokio::test]
    async fn require_isolation_rejects_host_process_and_cross_platform_fallback() -> TestResult {
        let dir = tempfile::tempdir()?;
        let runner = SandboxRunner::new();

        let host_spec = SandboxCommandSpec::new("/bin/true", dir.path()).with_config(
            SandboxConfig::new(Duration::from_secs(5))
                .with_isolation(SandboxIsolation::HostProcess)
                .with_require_isolation(true),
        );
        assert!(matches!(
            runner.run(&host_spec).await,
            Err(WorkerError::SandboxSetup(_))
        ));

        #[cfg(not(target_os = "linux"))]
        {
            let linux_spec = SandboxCommandSpec::new("/bin/true", dir.path()).with_config(
                SandboxConfig::new(Duration::from_secs(5))
                    .with_isolation(SandboxIsolation::LinuxNamespaceCgroup)
                    .with_require_isolation(true),
            );
            assert!(matches!(
                runner.run(&linux_spec).await,
                Err(WorkerError::SandboxSetup(_))
            ));
        }

        Ok(())
    }

    #[test]
    fn linux_unshare_args_and_cgroup_evacuation_handle_no_internal_processes() -> TestResult {
        let args = build_linux_unshare_args(
            "/bin/echo",
            &["hello".to_owned()],
            std::path::Path::new("/var/lib/dvalin-worker/workspaces/ws1"),
            None,
        );
        for flag in [
            "--user",
            "--map-root-user",
            "--pid",
            "--fork",
            "--ipc",
            "--uts",
            "--net",
            "--mount",
            "--mount-proc",
            "--kill-child",
        ] {
            assert!(args.iter().any(|a| a == flag), "missing {flag}");
        }

        let tools = LinuxMountTools {
            mount_bin: PathBuf::from("/bin/mount"),
            umount_bin: PathBuf::from("/bin/umount"),
            pivot_root_bin: PathBuf::from("/sbin/pivot_root"),
            mkdir_bin: PathBuf::from("/bin/mkdir"),
            rmdir_bin: PathBuf::from("/bin/rmdir"),
            ln_bin: PathBuf::from("/bin/ln"),
            readlink_bin: PathBuf::from("/bin/readlink"),
            staging_dir: PathBuf::from("/mnt"),
        };
        let mount_args = build_linux_unshare_args(
            "/bin/echo",
            &["hi".to_owned()],
            std::path::Path::new("/var/lib/dvalin-worker/workspaces/ws1"),
            Some(&tools),
        );
        assert!(mount_args.iter().any(|a| a.contains("pivot_root")));
        assert!(mount_args.iter().any(|a| a.contains("remount,ro,bind")));

        // Simulate cgroups v2 "no internal processes" rule with a service unit cgroup and a
        // delegated parent slice.
        let tmp = tempfile::tempdir()?;
        let cg_root = tmp.path();
        std::fs::write(cg_root.join("cgroup.controllers"), "cpu memory pids\n")?;
        let slice_dir = cg_root.join("system.slice");
        let service_dir = slice_dir.join("dvalin-worker.service");
        std::fs::create_dir_all(&service_dir)?;
        std::fs::write(slice_dir.join("cgroup.controllers"), "cpu memory pids\n")?;
        std::fs::write(slice_dir.join("cgroup.procs"), "")?;
        std::fs::write(service_dir.join("cgroup.controllers"), "cpu memory pids\n")?;
        std::fs::write(service_dir.join("cgroup.subtree_control"), "")?;
        std::fs::write(service_dir.join("cgroup.procs"), "12345\n")?;

        let cfg = SandboxConfig::new(Duration::from_secs(5))
            .with_max_memory_bytes(Some(1_048_576))
            .with_cpu_quota_percent(Some(200));

        // On mock regular fs `service_dir/cgroup.procs` remains non-empty so evacuation writes
        // `12345` into `dvalin-worker.leaf/cgroup.procs` and falls back to the clean parent slice.
        let child_1 =
            prepare_linux_cgroup_in(cg_root, "system.slice/dvalin-worker.service", &cfg, 1)
                .map_err(|e| format!("unexpected cgroup err: {e}"))?
                .ok_or("expected cgroup dir")?;
        assert!(
            service_dir
                .join("dvalin-worker.leaf/cgroup.procs")
                .is_file()
        );
        assert_eq!(
            std::fs::read_to_string(service_dir.join("dvalin-worker.leaf/cgroup.procs"))?,
            "12345"
        );
        assert_eq!(child_1.parent(), Some(slice_dir.as_path()));
        assert_eq!(
            std::fs::read_to_string(child_1.join("memory.max"))?,
            "1048576"
        );
        assert_eq!(
            std::fs::read_to_string(child_1.join("cpu.max"))?,
            "200000 100000"
        );
        let slice_subtree = std::fs::read_to_string(slice_dir.join("cgroup.subtree_control"))?;
        assert!(slice_subtree.contains("memory"));
        assert!(slice_subtree.contains("cpu"));

        // Once kernel moves `12345` out of `service_dir/cgroup.procs`, `service_dir` delegates
        // directly to child cgroups.
        std::fs::write(service_dir.join("cgroup.procs"), "")?;
        let child_2 =
            prepare_linux_cgroup_in(cg_root, "system.slice/dvalin-worker.service", &cfg, 2)
                .map_err(|e| format!("unexpected direct service cgroup err: {e}"))?
                .ok_or("expected service child cgroup dir")?;
        assert_eq!(child_2.parent(), Some(service_dir.as_path()));
        let service_subtree = std::fs::read_to_string(service_dir.join("cgroup.subtree_control"))?;
        assert!(service_subtree.contains("memory"));
        assert!(service_subtree.contains("cpu"));

        // Subsequent call from `dvalin-worker.leaf` creates a sibling sub-cgroup under service_dir.
        let child_3 = prepare_linux_cgroup_in(
            cg_root,
            "system.slice/dvalin-worker.service/dvalin-worker.leaf",
            &cfg,
            3,
        )
        .map_err(|e| format!("unexpected sibling cgroup err: {e}"))?
        .ok_or("expected sibling cgroup dir")?;
        assert_eq!(child_3.parent(), Some(service_dir.as_path()));

        Ok(())
    }
}
