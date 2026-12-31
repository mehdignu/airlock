//! Linux unprivileged OS sandbox:
//! - `CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWIPC` (SPEC S6, S11)
//! - Inherited `SCM_RIGHTS` loopback-to-host-proxy bridge (zero exposed host socket paths)
//! - Host process `PR_SET_DUMPABLE(0)` (blocks `/proc/<airlock>/mem` & `ptrace`)
//! - Fresh `/proc` mount + masked host IPC sockets & credential stores
//! - Landlock LSM write confinement (workspace + ephemeral session temp dir only)
//! - Minimal `seccomp-bpf` filter blocking `ptrace`, `process_vm_*`, `bpf`, `keyctl`, etc.

#![cfg(target_os = "linux")]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{IoSlice, IoSliceMut, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, Scope,
};
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sched::{CloneFlags, unshare};
use nix::sys::signal::{Signal, kill};
use nix::sys::socket::{
    AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType, recvmsg,
    sendmsg, socketpair,
};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, Pid, fork, getgid, getuid};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};
use thiserror::Error;

use crate::config::{DEFAULT_HOME_ALLOW_READ, SandboxSpec, build_child_env, expand_tilde};

#[derive(Debug, Error)]
pub enum LinuxSandboxError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("syscall error: {0}")]
    Nix(#[from] nix::errno::Errno),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("sandbox setup failed: {0}")]
    Setup(String),
}

/// Hardens the host `airlock` process so same-UID sandboxed children cannot `ptrace`
/// it or read `/proc/<airlock_pid>/mem` (SPEC S6).
pub fn harden_host_process() -> Result<(), LinuxSandboxError> {
    // SAFETY: `PR_SET_DUMPABLE` with value `0` is a standard process-local prctl call.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc != 0 {
        return Err(LinuxSandboxError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Handle returned to the host `airlock` CLI for a running Linux-sandboxed child.
pub struct LinuxSandboxHandle {
    pub child: Child,
    /// Host end of the `SOCK_SEQPACKET` `SCM_RIGHTS` channel receiving per-connection
    /// `UnixStream` fds from the in-netns loopback bridge.
    pub bridge_host_fd: OwnedFd,
}

impl LinuxSandboxHandle {
    /// Atomically kills the sandboxed child (PID 1 of the PID namespace -> kernel reaps
    /// the entire process tree, including `setsid()` descendants, SPEC L2).
    pub fn kill_tree(&mut self) {
        let pid = Pid::from_raw(self.child.id() as i32);
        let _ = kill(pid, Signal::SIGKILL);
        let _ = self.child.kill();
    }
}

/// Spawns `current_exe __sandbox-init` with an inherited `SCM_RIGHTS` bridge fd and a
/// private pipe carrying `SandboxSpec` (keeps proxy auth & ghost tokens out of `argv`/env).
pub fn spawn_sandboxed_child(spec: &SandboxSpec) -> Result<LinuxSandboxHandle, LinuxSandboxError> {
    let exe = std::env::current_exe()?;

    // 1. Create SOCK_SEQPACKET socketpair for passing per-connection stream fds via SCM_RIGHTS.
    let (host_bridge_fd, child_bridge_fd) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::empty(),
    )?;
    set_cloexec(host_bridge_fd.as_raw_fd(), true)?;
    set_cloexec(child_bridge_fd.as_raw_fd(), false)?;

    // 2. Create anonymous pipe to transmit JSON SandboxSpec securely without exposing it in argv.
    let (spec_read_fd, spec_write_fd) = nix::unistd::pipe()?;
    set_cloexec(spec_write_fd.as_raw_fd(), true)?;
    set_cloexec(spec_read_fd.as_raw_fd(), false)?;

    let spec_bytes = serde_json::to_vec(spec)?;
    let mut cmd = Command::new(&exe);
    cmd.arg("__sandbox-init")
        .arg("--bridge-fd")
        .arg(child_bridge_fd.as_raw_fd().to_string())
        .arg("--spec-fd")
        .arg(spec_read_fd.as_raw_fd().to_string());

    let child = cmd.spawn()?;

    // Parent closes the child ends immediately.
    drop(child_bridge_fd);
    drop(spec_read_fd);

    // Write spec and close write end so child reads EOF cleanly.
    // SAFETY: `spec_write_fd` is a valid owned pipe fd.
    let mut writer = unsafe { File::from_raw_fd(spec_write_fd.into_raw_fd()) };
    writer.write_all(&spec_bytes)?;
    drop(writer);

    Ok(LinuxSandboxHandle {
        child,
        bridge_host_fd: host_bridge_fd,
    })
}

/// Receives the next proxied connection stream fd over the `SCM_RIGHTS` channel (blocking).
/// Returns `Ok(None)` when the sandbox closes the bridge cleanly.
pub fn recv_bridge_stream(
    bridge_host_fd: RawFd,
) -> Result<Option<StdUnixStream>, LinuxSandboxError> {
    let mut byte = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut byte)];
    let mut cmsg_buf = nix::cmsg_space!(RawFd);

    let msg = match recvmsg::<()>(
        bridge_host_fd,
        &mut iov,
        Some(&mut cmsg_buf),
        MsgFlags::MSG_CMSG_CLOEXEC,
    ) {
        Ok(m) => m,
        Err(nix::errno::Errno::ECONNRESET) | Err(nix::errno::Errno::EPIPE) => return Ok(None),
        Err(e) => return Err(LinuxSandboxError::Nix(e)),
    };

    if msg.bytes == 0 {
        return Ok(None);
    }

    for cmsg in msg.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = cmsg
            && let Some(&fd) = fds.first()
        {
            // SAFETY: `fd` was freshly received via `SCM_RIGHTS` with `MSG_CMSG_CLOEXEC`.
            let stream = unsafe { StdUnixStream::from_raw_fd(fd) };
            return Ok(Some(stream));
        }
    }

    Ok(None)
}

/// Entrypoint for `airlock __sandbox-init` (runs single-threaded BEFORE any Tokio runtime).
/// Never returns normally; exits the process with the sandboxed agent's exit code.
pub fn run_sandbox_init(bridge_fd: RawFd, spec_fd: RawFd) -> ! {
    match run_sandbox_init_inner(bridge_fd, spec_fd) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("[airlock-sandbox] fatal sandbox initialization error: {e}");
            std::process::exit(127);
        }
    }
}

fn run_sandbox_init_inner(bridge_fd: RawFd, spec_fd: RawFd) -> Result<i32, LinuxSandboxError> {
    // Ensure outer init dies immediately if host `airlock` crashes or is SIGKILLed.
    set_pdeathsig_sigkill();
    set_cloexec(bridge_fd, true)?;

    // Read SandboxSpec from pipe and close it immediately.
    let spec: SandboxSpec = {
        // SAFETY: `spec_fd` was inherited specifically for reading the JSON spec.
        let mut reader = unsafe { File::from_raw_fd(spec_fd) };
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf)?;
        serde_json::from_slice(&buf)?
    };

    if spec.command.is_empty() {
        return Err(LinuxSandboxError::Setup("empty command".into()));
    }

    let uid = getuid().as_raw();
    let gid = getgid().as_raw();

    // Enter isolated user, network, PID, mount, and IPC namespaces (SPEC S6, S11).
    unshare(
        CloneFlags::CLONE_NEWUSER
            | CloneFlags::CLONE_NEWNET
            | CloneFlags::CLONE_NEWPID
            | CloneFlags::CLONE_NEWNS
            | CloneFlags::CLONE_NEWIPC,
    )?;

    // Map our host UID/GID 1:1 inside the new user namespace.
    fs::write("/proc/self/setgroups", "deny\n")?;
    fs::write("/proc/self/uid_map", format!("{uid} {uid} 1\n"))?;
    fs::write("/proc/self/gid_map", format!("{gid} {gid} 1\n"))?;

    // Fork into PID 1 of the newly created PID namespace.
    // SAFETY: Single-threaded process (`__sandbox-init` never starts Tokio).
    match unsafe { fork()? } {
        ForkResult::Parent { child } => {
            // Close bridge_fd in outer shim; PID 1 owns it now.
            let _ = nix::unistd::close(bridge_fd);
            loop {
                match waitpid(child, None) {
                    Ok(WaitStatus::Exited(_, code)) => return Ok(code),
                    Ok(WaitStatus::Signaled(_, sig, _)) => return Ok(128 + sig as i32),
                    Ok(_) => continue,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(e) => return Err(LinuxSandboxError::Nix(e)),
                }
            }
        }
        ForkResult::Child => {
            // Now PID 1 inside the new PID namespace!
            set_pdeathsig_sigkill();
            let code = run_namespace_pid1(bridge_fd, &spec)?;
            std::process::exit(code);
        }
    }
}

fn run_namespace_pid1(bridge_fd: RawFd, spec: &SandboxSpec) -> Result<i32, LinuxSandboxError> {
    // 1. Mount namespace isolation: make mounts private, mount fresh `/tmp`, `/dev/pts`, `/proc`,
    //    isolate `$HOME` (allowlist-only), mask host sockets/credentials, and lock down sensitive
    //    workspace config files (SPEC S6, S11).
    let devpts_isolated = setup_mount_namespace(spec)?;

    // 2. Bring up loopback interface (`lo`) inside our isolated `CLONE_NEWNET`.
    bring_up_loopback()?;

    // 3. Bind in-namespace loopback TCP listener on `127.0.0.1:0` and start bridge thread
    //    forwarding accepted TCP connections to host `airlock-proxy` via `SCM_RIGHTS`.
    let bridge_listener = TcpListener::bind("127.0.0.1:0")?;
    let bridge_port = bridge_listener.local_addr()?.port();
    set_cloexec(bridge_listener.as_raw_fd(), true)?;

    // Fork PID 2 (the actual AI agent) BEFORE spawning the bridge thread so `fork()` stays
    // strictly single-threaded!
    // SAFETY: Still single-threaded inside PID 1.
    match unsafe { fork()? } {
        ForkResult::Parent { child: agent_pid } => {
            // Now spawn the bridge accept loop thread inside PID 1.
            thread::spawn(move || {
                run_in_netns_bridge(bridge_listener, bridge_fd);
            });

            // Reap PID 2 (and any reparented grandchildren); exit as soon as PID 2 exits
            // (kernel automatically SIGKILLs any remaining processes in this PID namespace!).
            loop {
                match waitpid(None, None) {
                    Ok(WaitStatus::Exited(pid, code)) if pid == agent_pid => return Ok(code),
                    Ok(WaitStatus::Signaled(pid, sig, _)) if pid == agent_pid => {
                        return Ok(128 + sig as i32);
                    }
                    Ok(_) => continue,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(nix::errno::Errno::ECHILD) => return Ok(0),
                    Err(e) => return Err(LinuxSandboxError::Nix(e)),
                }
            }
        }
        ForkResult::Child => {
            // PID 2: the sandboxed AI agent process!
            set_pdeathsig_sigkill();
            drop(bridge_listener);
            let _ = nix::unistd::close(bridge_fd);

            // Prevent privilege escalation (`NO_NEW_PRIVS` is also required for Landlock + seccomp).
            // SAFETY: Standard process-local prctl call.
            let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
            if rc != 0 {
                return Err(LinuxSandboxError::Io(std::io::Error::last_os_error()));
            }

            // Apply Landlock LSM filesystem write confinement (SPEC S11).
            apply_landlock(spec, devpts_isolated)?;

            // Apply seccomp-bpf syscall filter (blocks ptrace/mount/TIOCSTI/AF_UNIX, SPEC S6).
            apply_seccomp(spec)?;

            // Build sanitized child environment and exec target agent.
            let child_env = build_child_env(spec, bridge_port, std::env::vars());
            exec_target(&spec.command, &child_env)?;
            unreachable!()
        }
    }
}

fn fail_or_degrade(
    allow_degraded: bool,
    context: &str,
    err: impl std::fmt::Display,
) -> Result<(), LinuxSandboxError> {
    if allow_degraded {
        eprintln!(
            "[airlock-sandbox] WARNING: {context} failed ({err}); continuing because --allow-degraded-sandbox was set."
        );
        Ok(())
    } else {
        Err(LinuxSandboxError::Setup(format!(
            "{context} failed: {err} (pass --allow-degraded-sandbox or --no-sandbox to explicitly opt out)"
        )))
    }
}

fn resolve_sandbox_path(entry: &str, workspace_dir: &Path, home: Option<&str>) -> PathBuf {
    if entry.starts_with('~') {
        expand_tilde(entry, home)
    } else if Path::new(entry).is_absolute() {
        PathBuf::from(entry)
    } else {
        workspace_dir.join(entry)
    }
}

fn setup_mount_namespace(spec: &SandboxSpec) -> Result<bool, LinuxSandboxError> {
    // Prevent mount propagation back to host namespace (ALWAYS fail closed).
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .map_err(|e| LinuxSandboxError::Setup(format!("MS_PRIVATE on /: {e}")))?;

    // 1. Overmount `/tmp` with a fresh private `tmpfs`, hiding all host `/tmp` sockets
    //    (tmux, X11, ssh-agent, vscode-ipc, airlock-control, etc.) while preserving
    //    `workspace_dir` (if under `/tmp`), `session_tmp_dir`, and the ephemeral CA bundle.
    if let Err(e) = mount_private_tmp(spec) {
        fail_or_degrade(spec.allow_degraded_sandbox, "private /tmp tmpfs mount", e)?;
    }

    // 2. Overmount `/dev/shm` and `/var/tmp` with fresh private `tmpfs` instances.
    if Path::new("/dev/shm").is_dir()
        && let Err(e) = mount(
            Some("tmpfs"),
            "/dev/shm",
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            Some("size=64m,mode=1777"),
        )
    {
        fail_or_degrade(
            spec.allow_degraded_sandbox,
            "private /dev/shm tmpfs mount",
            e,
        )?;
    }
    if Path::new("/var/tmp").is_dir()
        && !spec.workspace_dir.starts_with("/var/tmp")
        && !spec.session_tmp_dir.starts_with("/var/tmp")
        && let Err(e) = mount(
            Some("tmpfs"),
            "/var/tmp",
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some("size=128m,mode=1777"),
        )
    {
        fail_or_degrade(
            spec.allow_degraded_sandbox,
            "private /var/tmp tmpfs mount",
            e,
        )?;
    }

    // 2b. Mount a fresh private `devpts` (`newinstance`) on `/dev/pts` and bind `/dev/pts/ptmx`
    //     over `/dev/ptmx` so ALL other host terminal PTYs (`/dev/pts/0`, `/dev/pts/1`, ...)
    //     vanish completely from the sandbox (preventing cross-terminal snooping/injection),
    //     while inherited stdio + `/dev/tty` and in-sandbox `openpty()` continue working (SPEC S11).
    let devpts_isolated = match mount_private_devpts() {
        Ok(isolated) => isolated,
        Err(e) => {
            fail_or_degrade(
                spec.allow_degraded_sandbox,
                "private /dev/pts devpts mount",
                e,
            )?;
            false
        }
    };

    // 3. Mount fresh `/proc` reflecting only our isolated PID namespace (blocks host `/proc/<airlock>`).
    //    Fallback via a temporary mountpoint handles kernels where `/proc` has locked submounts.
    let proc_mounted = mount(
        Some("proc"),
        "/proc",
        Some("proc"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        None::<&str>,
    )
    .or_else(|_| {
        let tmp_proc = Path::new("/tmp/.airlock-proc");
        let _ = fs::create_dir_all(tmp_proc);
        mount(
            Some("proc"),
            tmp_proc,
            Some("proc"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            None::<&str>,
        )?;
        mount(
            Some(tmp_proc),
            "/proc",
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REC,
            None::<&str>,
        )
    });
    if let Err(e) = proc_mounted {
        fail_or_degrade(spec.allow_degraded_sandbox, "isolated /proc mount", e)?;
    }

    // 4. Empty read-only `mode=0000` tmpfs directory placed outside `session_tmp_dir`
    //    (in private `/tmp`, which Landlock keeps read-only) used to mask host directories.
    let empty_mask_dir = PathBuf::from("/tmp/.airlock-mask");
    fs::create_dir_all(&empty_mask_dir)?;
    if let Err(e) = mount(
        Some("tmpfs"),
        &empty_mask_dir,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC | MsFlags::MS_RDONLY,
        Some("size=4k,mode=0000"),
    ) {
        fail_or_degrade(spec.allow_degraded_sandbox, "empty mask tmpfs mount", e)?;
    }

    // If `devpts` isolation failed under `--allow-degraded-sandbox`, still mask `/dev/pts`
    // so host terminals are NEVER exposed.
    if !devpts_isolated && Path::new("/dev/pts").is_dir() {
        let _ = mask_path(Path::new("/dev/pts"), &empty_mask_dir);
    }

    // 4b. Replace `$HOME` with an allowlist-only private `tmpfs` (`filesystem.isolate_home: true`
    //     by default) exposing only the workspace, optional `agent_state_dir`, developer toolchains,
    //     and `filesystem.allow_read`. Hides `~/.claude.json`, `~/.config/gcloud`, `~/.azure`,
    //     browser profiles, shell history, and any unknown dotfiles by default (SPEC S11).
    if spec.filesystem.isolate_home
        && let Err(e) = mount_private_home(spec)
    {
        fail_or_degrade(
            spec.allow_degraded_sandbox,
            "allowlist-only $HOME tmpfs mount",
            e,
        )?;
    }

    // 5. Mask host IPC sockets, container daemons, `/run/user/<uid>`, resolvers,
    //    Airlock's host-only control dir, and `deny_read` credential stores (SPEC S6, S11).
    let uid = getuid().as_raw();
    let mut raw_mask_paths: Vec<PathBuf> = vec![
        PathBuf::from("/var/run/docker.sock"),
        PathBuf::from("/run/docker.sock"),
        PathBuf::from("/run/docker"),
        PathBuf::from("/run/podman"),
        PathBuf::from("/run/containerd"),
        PathBuf::from("/run/crio"),
        PathBuf::from("/run/systemd/resolve"),
        PathBuf::from("/run/dbus"),
        PathBuf::from("/var/run/dbus"),
        PathBuf::from("/var/run/nscd"),
        PathBuf::from(format!("/run/user/{uid}")),
        PathBuf::from(format!("/var/run/user/{uid}")),
        std::env::temp_dir().join(format!("airlock-control-{uid}")),
        PathBuf::from(format!("/tmp/airlock-control-{uid}")),
    ];
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        raw_mask_paths.push(PathBuf::from(xdg));
    }

    let home = std::env::var("HOME").ok();
    // Defense-in-depth: mask common home-directory host daemon/agent socket dirs even if
    // a user opts into `filesystem.allow_unix_sockets: true`.
    for home_socket_dir in [
        "~/.1password",
        "~/.docker/desktop",
        "~/.colima",
        "~/.orbstack",
        "~/.rancher",
        "~/.lima",
    ] {
        raw_mask_paths.push(expand_tilde(home_socket_dir, home.as_deref()));
    }
    for entry in &spec.filesystem.deny_read {
        raw_mask_paths.push(expand_tilde(entry, home.as_deref()));
    }

    let mut canonical_masks: BTreeSet<PathBuf> = BTreeSet::new();
    for p in raw_mask_paths {
        match fs::canonicalize(&p) {
            Ok(c) => {
                if c == spec.session_tmp_dir
                    || spec.session_tmp_dir.starts_with(&c)
                    || c == spec.workspace_dir
                    || spec.workspace_dir.starts_with(&c)
                    || spec
                        .agent_state_dir
                        .as_ref()
                        .is_some_and(|d| c == *d || d.starts_with(&c))
                {
                    continue;
                }
                canonical_masks.insert(c);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) => {}
            Err(e) => {
                fail_or_degrade(
                    spec.allow_degraded_sandbox,
                    &format!("inspect mask target '{}'", p.display()),
                    e,
                )?;
            }
        }
    }

    let mut masked_so_far: Vec<PathBuf> = Vec::new();
    for p in canonical_masks {
        if masked_so_far.iter().any(|parent| p.starts_with(parent)) {
            continue;
        }
        if let Err(e) = mask_path(&p, &empty_mask_dir) {
            fail_or_degrade(
                spec.allow_degraded_sandbox,
                &format!("mask host path '{}'", p.display()),
                e,
            )?;
        } else {
            masked_so_far.push(p);
        }
    }

    // 6. Protect existing sensitive workspace files (`deny_write`, nested `.git` repos,
    //    and submodule `.git/modules/**/config|hooks`, SPEC S11):
    //    First anchor existing parent directories (such as `.git`, `.vscode`, `.claude`,
    //    and parents of nested `.git` repos) by bind-mounting them onto themselves
    //    (read-write) so the agent CANNOT bypass `.git/config` protection by renaming
    //    `.git` -> `.git.old` (`EBUSY` on mountpoints), while normal `git` writes to
    //    `.git/index`, `.git/HEAD`, and `.git/objects` keep working.
    //    Then bind-mount existing `deny_write` leaves read-only (or mask `airlock.yaml`).
    //    Non-existent `deny_write` paths and newly created nested `.git` repos are
    //    enforced via symlink-safe post-run quarantine + exit code 194 in `airlock-cli`.
    let mut anchor_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut ro_bind_targets: BTreeSet<PathBuf> = BTreeSet::new();
    let mut mask_leaf_targets: BTreeSet<PathBuf> = BTreeSet::new();

    if collect_existing_git_protections(&spec.workspace_dir, &mut anchor_dirs, &mut ro_bind_targets)
    {
        eprintln!(
            "[airlock-sandbox] warning: workspace exceeded 200,000 directories during pre-launch nested-.git mount scan; deeply nested .git repos beyond this cap may not be mount-protected."
        );
    }

    // Mask & protect the active `--policy` file if it resides inside the workspace,
    // regardless of what filename the user chose (e.g. `--policy ./dev-policy.yaml`).
    if let Some(policy_path) = &spec.active_policy_path
        && policy_path.starts_with(&spec.workspace_dir)
        && policy_path.exists()
    {
        let mut cursor = policy_path.parent();
        while let Some(parent) = cursor {
            if parent == spec.workspace_dir || !parent.starts_with(&spec.workspace_dir) {
                break;
            }
            if let Ok(m) = fs::symlink_metadata(parent)
                && m.is_dir()
                && !m.file_type().is_symlink()
            {
                anchor_dirs.insert(parent.to_path_buf());
            }
            cursor = parent.parent();
        }
        mask_leaf_targets.insert(policy_path.clone());
    }

    for entry in &spec.filesystem.deny_write {
        let target = resolve_sandbox_path(entry, &spec.workspace_dir, home.as_deref());
        let mut cursor = target.parent();
        while let Some(parent) = cursor {
            if parent == spec.workspace_dir || !parent.starts_with(&spec.workspace_dir) {
                break;
            }
            if let Ok(m) = fs::symlink_metadata(parent)
                && m.is_dir()
                && !m.file_type().is_symlink()
            {
                anchor_dirs.insert(parent.to_path_buf());
            }
            cursor = parent.parent();
        }
        if target.exists() {
            if entry == "airlock.yaml" {
                mask_leaf_targets.insert(target);
            } else {
                ro_bind_targets.insert(target);
            }
        }
    }

    for dir in anchor_dirs {
        if let Err(e) = anchor_dir_against_rename(&dir) {
            fail_or_degrade(
                spec.allow_degraded_sandbox,
                &format!("anchor parent directory '{}' against rename", dir.display()),
                e,
            )?;
        }
    }

    for target in mask_leaf_targets {
        if let Err(e) = mask_path(&target, &empty_mask_dir) {
            fail_or_degrade(
                spec.allow_degraded_sandbox,
                &format!("mask deny_write path '{}'", target.display()),
                e,
            )?;
        }
    }

    for target in ro_bind_targets {
        if let Err(e) = make_path_readonly_bind(&target) {
            fail_or_degrade(
                spec.allow_degraded_sandbox,
                &format!("protect deny_write path '{}'", target.display()),
                e,
            )?;
        }
    }

    Ok(devpts_isolated)
}

/// Breadth-first scan of `workspace_dir` without following symlinks to discover pre-existing
/// top-level `.git`, nested `.git` repos/worktree pointer files, and `.git/modules/**/config|hooks`
/// so they are anchored against rename and read-only bind-mounted before launching the child.
/// Only **directories** count toward the scan cap (non-`.git` regular files are skipped via `d_type`).
/// Returns `true` if the scan hit the directory cap.
fn collect_existing_git_protections(
    workspace_dir: &Path,
    anchor_dirs: &mut BTreeSet<PathBuf>,
    ro_bind_targets: &mut BTreeSet<PathBuf>,
) -> bool {
    const MAX_DIRS: usize = 200_000;
    let mut dirs_visited = 0usize;
    let mut truncated = false;
    let mut queue = VecDeque::new();
    queue.push_back(workspace_dir.to_path_buf());

    while let Some(dir) = queue.pop_front() {
        dirs_visited += 1;
        if dirs_visited > MAX_DIRS {
            truncated = true;
            break;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                eprintln!(
                    "[airlock-sandbox] warning: unable to scan '{}' for nested .git repos ({e}); nested repos inside may not be mount-protected.",
                    dir.display()
                );
                continue;
            }
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let path = entry.path();

            if name == ".git" {
                // Anchor every ancestor directory between `workspace_dir` and this `.git`
                // so a nested repo cannot be bypassed by renaming its parent directory either.
                let mut cursor = path.parent();
                while let Some(parent) = cursor {
                    if parent == workspace_dir || !parent.starts_with(workspace_dir) {
                        break;
                    }
                    anchor_dirs.insert(parent.to_path_buf());
                    cursor = parent.parent();
                }

                if ft.is_dir() && !ft.is_symlink() {
                    anchor_dirs.insert(path.clone());
                    for leaf in ["config", "hooks"] {
                        let p = path.join(leaf);
                        if fs::symlink_metadata(&p).is_ok() {
                            ro_bind_targets.insert(p);
                        }
                    }
                    let modules_dir = path.join("modules");
                    if let Ok(m) = fs::symlink_metadata(&modules_dir)
                        && m.is_dir()
                        && !m.file_type().is_symlink()
                    {
                        collect_git_modules_protections(
                            workspace_dir,
                            &modules_dir,
                            anchor_dirs,
                            ro_bind_targets,
                            &mut dirs_visited,
                            MAX_DIRS,
                            &mut truncated,
                        );
                    }
                } else if ft.is_file() && !ft.is_symlink() {
                    // Git worktree or submodule `.git` pointer file (`gitdir: ...`).
                    ro_bind_targets.insert(path);
                }
                continue;
            }

            if ft.is_dir() && !ft.is_symlink() {
                queue.push_back(path);
            }
        }
    }

    truncated
}

fn collect_git_modules_protections(
    workspace_dir: &Path,
    modules_dir: &Path,
    anchor_dirs: &mut BTreeSet<PathBuf>,
    ro_bind_targets: &mut BTreeSet<PathBuf>,
    dirs_visited: &mut usize,
    max_dirs: usize,
    truncated: &mut bool,
) {
    anchor_dirs.insert(modules_dir.to_path_buf());
    let mut queue = VecDeque::new();
    queue.push_back(modules_dir.to_path_buf());
    while let Some(dir) = queue.pop_front() {
        *dirs_visited += 1;
        if *dirs_visited > max_dirs {
            *truncated = true;
            return;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                eprintln!(
                    "[airlock-sandbox] warning: unable to scan '{}' for nested .git repos ({e}); nested repos inside may not be mount-protected.",
                    dir.display()
                );
                continue;
            }
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if (name == "config" || name == "hooks") && !ft.is_symlink() {
                let mut cursor = path.parent();
                while let Some(parent) = cursor {
                    if parent == workspace_dir || !parent.starts_with(workspace_dir) {
                        break;
                    }
                    anchor_dirs.insert(parent.to_path_buf());
                    cursor = parent.parent();
                }
                ro_bind_targets.insert(path);
                continue;
            }
            if name == "objects" || name == "logs" || name == "refs" {
                continue;
            }
            if ft.is_dir() && !ft.is_symlink() {
                queue.push_back(path);
            }
        }
    }
}

/// Bind-mounts a workspace subdirectory (such as `.git`) onto itself (read-write) so it becomes
/// a mountpoint. Linux rejects `rename()` and `rmdir()` on mountpoints with `EBUSY`, blocking
/// `.git` directory-swap bypasses while preserving normal `git` operations inside `.git/`.
fn anchor_dir_against_rename(dir: &Path) -> Result<(), LinuxSandboxError> {
    mount(
        Some(dir),
        dir,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )?;
    Ok(())
}

/// Mounts a fresh private `devpts` (`newinstance`) on `/dev/pts` and binds `/dev/pts/ptmx`
/// over `/dev/ptmx` so host terminals in `/dev/pts/*` are completely invisible and unreachable
/// inside the sandbox, while in-sandbox PTY creation (`openpty()`) continues working.
fn mount_private_devpts() -> Result<bool, LinuxSandboxError> {
    if !Path::new("/dev/pts").is_dir() {
        return Ok(false);
    }
    mount(
        Some("devpts"),
        "/dev/pts",
        Some("devpts"),
        MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        Some("newinstance,ptmxmode=0666,mode=0600"),
    )?;
    if Path::new("/dev/ptmx").exists() && Path::new("/dev/pts/ptmx").exists() {
        mount(
            Some("/dev/pts/ptmx"),
            "/dev/ptmx",
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )?;
    }
    Ok(true)
}

/// Replaces host `$HOME` with an allowlist-only private `tmpfs` preserving ONLY:
/// - Read-write: `workspace_dir`, `agent_state_dir`, `session_tmp_dir`, `ca_bundle_path`,
///   and explicit `filesystem.writable` paths that reside under `$HOME`.
/// - Read-only: standard user-installed developer toolchains (`DEFAULT_HOME_ALLOW_READ`),
///   explicit `filesystem.allow_read` entries, safe host `$PATH` directories under `$HOME`,
///   and the parent directory of the resolved `spec.command[0]` executable if under `$HOME`
///   (excluding anything covered by `deny_read`).
fn mount_private_home(spec: &SandboxSpec) -> Result<(), LinuxSandboxError> {
    let Ok(home_str) = std::env::var("HOME") else {
        return Ok(());
    };
    if home_str.is_empty() {
        return Ok(());
    }
    let home_dir = match fs::canonicalize(&home_str) {
        Ok(p) if p.is_dir() && p != Path::new("/") => p,
        _ => return Ok(()),
    };

    // Build canonicalized `deny_read` exclusion set so allowlisted paths can never expose them.
    let mut deny_read_paths: Vec<PathBuf> = Vec::new();
    for entry in &spec.filesystem.deny_read {
        let expanded = expand_tilde(entry, Some(&home_str));
        deny_read_paths.push(expanded.clone());
        if let Ok(c) = fs::canonicalize(&expanded) {
            deny_read_paths.push(c);
        }
    }
    let is_denied_read =
        |p: &Path| -> bool { deny_read_paths.iter().any(|d| p == d || p.starts_with(d)) };

    // 1. Collect read-write paths strictly inside `$HOME`.
    let mut rw_targets: BTreeSet<PathBuf> = BTreeSet::new();
    for cand in [
        Some(spec.workspace_dir.clone()),
        spec.agent_state_dir.clone(),
        Some(spec.session_tmp_dir.clone()),
        Some(spec.ca_bundle_path.clone()),
    ]
    .into_iter()
    .flatten()
    {
        if cand != home_dir && cand.starts_with(&home_dir) && cand.exists() {
            rw_targets.insert(cand);
        }
    }
    for w in &spec.filesystem.writable {
        let resolved = resolve_sandbox_path(w, &spec.workspace_dir, Some(&home_str));
        if resolved != home_dir && resolved.starts_with(&home_dir) && resolved.exists() {
            rw_targets.insert(resolved);
        }
    }
    // Deduplicate nested rw paths (keep outermost rw mount).
    let mut rw_mounted: Vec<PathBuf> = Vec::new();
    for p in rw_targets {
        if !rw_mounted.iter().any(|parent| p.starts_with(parent)) {
            rw_mounted.push(p);
        }
    }

    // 2. Collect read-only allowlist paths strictly inside `$HOME`.
    let mut ro_candidates: BTreeSet<PathBuf> = BTreeSet::new();
    for entry in DEFAULT_HOME_ALLOW_READ
        .iter()
        .copied()
        .chain(spec.filesystem.allow_read.iter().map(String::as_str))
    {
        let resolved = expand_tilde(entry, Some(&home_str));
        if resolved != home_dir && resolved.starts_with(&home_dir) {
            ro_candidates.insert(resolved);
        }
    }
    // Include safe `$PATH` directories under `$HOME` so user-installed CLIs remain runnable.
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            if let Ok(c) = fs::canonicalize(&dir)
                && c != home_dir
                && c.starts_with(&home_dir)
                && c.is_dir()
            {
                ro_candidates.insert(c);
            }
        }
    }
    // Include the parent dir of the resolved target command if it lives inside `$HOME`.
    if let Some(cmd0) = spec.command.first() {
        let cmd_path = Path::new(cmd0);
        let resolved_cmd = if cmd_path.components().count() > 1 {
            fs::canonicalize(cmd_path).ok()
        } else {
            std::env::var_os("PATH").and_then(|paths| {
                std::env::split_paths(&paths)
                    .map(|d| d.join(cmd0))
                    .find(|p| p.is_file())
                    .and_then(|p| fs::canonicalize(p).ok())
            })
        };
        if let Some(bin_path) = resolved_cmd
            && let Some(parent) = bin_path.parent()
            && parent != home_dir
            && parent.starts_with(&home_dir)
        {
            ro_candidates.insert(parent.to_path_buf());
        }
    }

    let new_home = PathBuf::from("/tmp/.airlock-new-home");
    fs::create_dir_all(&new_home)?;
    mount(
        Some("tmpfs"),
        &new_home,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some("size=16m,mode=0755"),
    )?;

    // Mount read-write paths into `new_home`.
    for target in &rw_mounted {
        if let Ok(rel) = target.strip_prefix(&home_dir) {
            let staged = new_home.join(rel);
            let Ok(meta) = fs::metadata(target) else {
                continue;
            };
            if meta.is_dir() {
                fs::create_dir_all(&staged)?;
                mount(
                    Some(target),
                    &staged,
                    None::<&str>,
                    MsFlags::MS_BIND | MsFlags::MS_REC,
                    None::<&str>,
                )?;
            } else if meta.is_file() {
                if let Some(parent) = staged.parent() {
                    fs::create_dir_all(parent)?;
                }
                let _ = File::create(&staged)?;
                mount(
                    Some(target),
                    &staged,
                    None::<&str>,
                    MsFlags::MS_BIND,
                    None::<&str>,
                )?;
            }
        }
    }

    // Mount read-only allowlisted paths into `new_home`, skipping any overlaps with rw or deny_read.
    let mut ro_mounted: Vec<PathBuf> = Vec::new();
    for target in ro_candidates {
        if is_denied_read(&target) {
            continue;
        }
        if let Ok(canon) = fs::canonicalize(&target)
            && is_denied_read(&canon)
        {
            continue;
        }
        if rw_mounted
            .iter()
            .any(|rw| target.starts_with(rw) || rw.starts_with(&target))
        {
            continue;
        }
        if ro_mounted.iter().any(|parent| target.starts_with(parent)) {
            continue;
        }
        let Ok(meta) = fs::metadata(&target) else {
            continue;
        };
        let Ok(rel) = target.strip_prefix(&home_dir) else {
            continue;
        };
        let staged = new_home.join(rel);
        if meta.is_dir() {
            fs::create_dir_all(&staged)?;
            if mount(
                Some(&target),
                &staged,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            )
            .is_ok()
            {
                let ro_flags = existing_locked_mount_flags(&staged)
                    | MsFlags::MS_BIND
                    | MsFlags::MS_REMOUNT
                    | MsFlags::MS_RDONLY;
                let _ = mount(None::<&str>, &staged, None::<&str>, ro_flags, None::<&str>);
                ro_mounted.push(target);
            }
        } else if meta.is_file() {
            if let Some(parent) = staged.parent() {
                fs::create_dir_all(parent)?;
            }
            if File::create(&staged).is_ok()
                && mount(
                    Some(&target),
                    &staged,
                    None::<&str>,
                    MsFlags::MS_BIND,
                    None::<&str>,
                )
                .is_ok()
            {
                let ro_flags = existing_locked_mount_flags(&staged)
                    | MsFlags::MS_BIND
                    | MsFlags::MS_REMOUNT
                    | MsFlags::MS_RDONLY;
                let _ = mount(None::<&str>, &staged, None::<&str>, ro_flags, None::<&str>);
                ro_mounted.push(target);
            }
        }
    }

    // Bind `new_home` over `$HOME` (preserving child mounts via MS_REC), then clean up staging dir.
    mount(
        Some(&new_home),
        &home_dir,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )?;
    let _ = umount2(&new_home, MntFlags::MNT_DETACH);
    let _ = fs::remove_dir(&new_home);

    // Re-anchor current working directory inside the new mount namespace (critical if workspace is under `$HOME`).
    std::env::set_current_dir(&spec.workspace_dir)?;
    Ok(())
}

/// Replaces host `/tmp` with a fresh private `tmpfs` while preserving `workspace_dir`
/// (if located under `/tmp`), `session_tmp_dir`, and the ephemeral CA bundle.
fn mount_private_tmp(spec: &SandboxSpec) -> Result<(), LinuxSandboxError> {
    if !Path::new("/tmp").is_dir() {
        return Ok(());
    }
    let ca_bundle_bytes = fs::read(&spec.ca_bundle_path)?;

    let new_tmp = spec.session_tmp_dir.join(".airlock-new-tmp");
    fs::create_dir_all(&new_tmp)?;
    mount(
        Some("tmpfs"),
        &new_tmp,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some("size=512m,mode=1777"),
    )?;

    let home = std::env::var("HOME").ok();
    let mut preserved_tmp_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(rel) = spec.workspace_dir.strip_prefix("/tmp")
        && !rel.as_os_str().is_empty()
    {
        preserved_tmp_dirs.push(spec.workspace_dir.clone());
    }
    if let Some(state_dir) = &spec.agent_state_dir
        && let Ok(rel) = state_dir.strip_prefix("/tmp")
        && !rel.as_os_str().is_empty()
        && !preserved_tmp_dirs
            .iter()
            .any(|existing| state_dir.starts_with(existing))
        && state_dir.is_dir()
    {
        preserved_tmp_dirs.push(state_dir.clone());
    }
    for w in &spec.filesystem.writable {
        let resolved = resolve_sandbox_path(w, &spec.workspace_dir, home.as_deref());
        if let Ok(rel) = resolved.strip_prefix("/tmp")
            && !rel.as_os_str().is_empty()
            && !preserved_tmp_dirs
                .iter()
                .any(|existing| resolved.starts_with(existing))
            && resolved.is_dir()
        {
            preserved_tmp_dirs.push(resolved);
        }
    }

    for dir in &preserved_tmp_dirs {
        if let Ok(rel) = dir.strip_prefix("/tmp") {
            let staged = new_tmp.join(rel);
            fs::create_dir_all(&staged)?;
            mount(
                Some(dir),
                &staged,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            )?;
        }
    }

    if let Ok(rel) = spec.session_tmp_dir.strip_prefix("/tmp")
        && !rel.as_os_str().is_empty()
    {
        let staged_sess = new_tmp.join(rel);
        fs::create_dir_all(&staged_sess)?;
        fs::set_permissions(&staged_sess, fs::Permissions::from_mode(0o700))?;
    }
    if let Ok(rel) = spec.ca_bundle_path.strip_prefix("/tmp")
        && !rel.as_os_str().is_empty()
    {
        let staged_ca = new_tmp.join(rel);
        if let Some(parent) = staged_ca.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&staged_ca, &ca_bundle_bytes)?;
        fs::set_permissions(&staged_ca, fs::Permissions::from_mode(0o600))?;
    }

    mount(
        Some(&new_tmp),
        "/tmp",
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )?;

    if !spec.session_tmp_dir.starts_with("/tmp") {
        let _ = umount2(&new_tmp, MntFlags::MNT_DETACH);
        let _ = fs::remove_dir(&new_tmp);
    }

    // Re-anchor current working directory inside the new mount namespace.
    std::env::set_current_dir(&spec.workspace_dir)?;
    Ok(())
}

fn mask_path(target: &Path, empty_mask_dir: &Path) -> Result<(), LinuxSandboxError> {
    let meta = match fs::metadata(target) {
        Ok(m) => m,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(());
        }
        Err(e) => return Err(LinuxSandboxError::Io(e)),
    };
    let src: &Path = if meta.is_dir() {
        empty_mask_dir
    } else {
        Path::new("/dev/null")
    };
    mount(
        Some(src),
        target,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )?;
    let flags = existing_locked_mount_flags(target)
        | MsFlags::MS_BIND
        | MsFlags::MS_REMOUNT
        | MsFlags::MS_RDONLY;
    mount(None::<&str>, target, None::<&str>, flags, None::<&str>)?;
    Ok(())
}

fn make_path_readonly_bind(target: &Path) -> Result<(), LinuxSandboxError> {
    mount(
        Some(target),
        target,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )?;
    let flags = existing_locked_mount_flags(target)
        | MsFlags::MS_BIND
        | MsFlags::MS_REMOUNT
        | MsFlags::MS_RDONLY;
    mount(None::<&str>, target, None::<&str>, flags, None::<&str>)?;
    Ok(())
}

/// Preserves existing locked mount flags (e.g. `MS_NOSUID`, `MS_NODEV`, `MS_NOEXEC`) required
/// by the Linux kernel for unprivileged `MS_BIND | MS_REMOUNT | MS_RDONLY` inside `CLONE_NEWUSER`.
fn existing_locked_mount_flags(target: &Path) -> MsFlags {
    let mut flags = MsFlags::empty();
    if let Ok(st) = nix::sys::statvfs::statvfs(target) {
        let raw = st.flags().bits();
        if (raw & libc::ST_NOSUID) != 0 {
            flags |= MsFlags::MS_NOSUID;
        }
        if (raw & libc::ST_NODEV) != 0 {
            flags |= MsFlags::MS_NODEV;
        }
        if (raw & libc::ST_NOEXEC) != 0 {
            flags |= MsFlags::MS_NOEXEC;
        }
        if (raw & libc::ST_NOATIME) != 0 {
            flags |= MsFlags::MS_NOATIME;
        }
        if (raw & libc::ST_NODIRATIME) != 0 {
            flags |= MsFlags::MS_NODIRATIME;
        }
        if (raw & libc::ST_RELATIME) != 0 {
            flags |= MsFlags::MS_RELATIME;
        }
    }
    flags
}

/// Brings up the `lo` interface inside the fresh `CLONE_NEWNET` namespace via `SIOCSIFFLAGS`.
fn bring_up_loopback() -> Result<(), LinuxSandboxError> {
    // SAFETY: Standard ioctl on a freshly created AF_INET DGRAM socket for interface "lo".
    unsafe {
        let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if sock < 0 {
            return Err(LinuxSandboxError::Io(std::io::Error::last_os_error()));
        }
        let mut ifr: libc::ifreq = std::mem::zeroed();
        ifr.ifr_name[0] = b'l' as libc::c_char;
        ifr.ifr_name[1] = b'o' as libc::c_char;

        if libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr) < 0 {
            let err = std::io::Error::last_os_error();
            libc::close(sock);
            return Err(LinuxSandboxError::Io(err));
        }
        ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        if libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &mut ifr) < 0 {
            let err = std::io::Error::last_os_error();
            libc::close(sock);
            return Err(LinuxSandboxError::Io(err));
        }
        libc::close(sock);
    }
    Ok(())
}

/// Maximum concurrent TCP connections spliced by the in-namespace loopback bridge
/// (matches `airlock-proxy`'s connection cap to prevent thread-exhaustion DoS).
const MAX_BRIDGE_CONNS: usize = 128;

/// In-namespace loopback TCP bridge passing each accepted connection to the host proxy via `SCM_RIGHTS`.
fn run_in_netns_bridge(listener: TcpListener, bridge_fd: RawFd) {
    let active = Arc::new(AtomicUsize::new(0));

    for accepted in listener.incoming() {
        let Ok(tcp) = accepted else {
            break;
        };
        if active.load(Ordering::Relaxed) >= MAX_BRIDGE_CONNS {
            drop(tcp);
            continue;
        }
        let _ = tcp.set_nodelay(true);
        let Ok((local_unix, remote_unix)) = socketpair(
            AddressFamily::Unix,
            SockType::Stream,
            None,
            SockFlag::SOCK_CLOEXEC,
        ) else {
            continue;
        };

        let marker = [1u8; 1];
        let iov = [IoSlice::new(&marker)];
        let fds = [remote_unix.as_raw_fd()];
        let cmsgs = [ControlMessage::ScmRights(&fds)];
        let send_res = sendmsg::<()>(bridge_fd, &iov, &cmsgs, MsgFlags::empty(), None);
        drop(remote_unix);

        if send_res.is_err() {
            break;
        }

        // SAFETY: `local_unix` is a valid owned SOCK_STREAM Unix fd.
        let unix_stream = unsafe { StdUnixStream::from_raw_fd(local_unix.into_raw_fd()) };
        active.fetch_add(1, Ordering::Relaxed);
        spawn_bidirectional_splice(tcp, unix_stream, Arc::clone(&active));
    }
}

struct ActiveBridgeGuard(Arc<AtomicUsize>);

impl Drop for ActiveBridgeGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn spawn_bidirectional_splice(tcp: TcpStream, unix: StdUnixStream, active: Arc<AtomicUsize>) {
    let Ok(mut tcp_r) = tcp.try_clone() else {
        active.fetch_sub(1, Ordering::Relaxed);
        return;
    };
    let mut tcp_w = tcp;
    let Ok(mut unix_r) = unix.try_clone() else {
        active.fetch_sub(1, Ordering::Relaxed);
        return;
    };
    let mut unix_w = unix;

    let guard = Arc::new(ActiveBridgeGuard(active));
    let g1 = Arc::clone(&guard);
    thread::spawn(move || {
        let _g = g1;
        let _ = std::io::copy(&mut tcp_r, &mut unix_w);
        let _ = unix_w.shutdown(std::net::Shutdown::Write);
    });
    thread::spawn(move || {
        let _g = guard;
        let _ = std::io::copy(&mut unix_r, &mut tcp_w);
        let _ = tcp_w.shutdown(std::net::Shutdown::Write);
    });
}

/// Applies Landlock LSM rules:
/// - Hard-requires at least **ABI v3** (`WriteFile` + `Refer` + `Truncate`) by default so older
///   kernels (< Linux 6.2) cannot silently drop truncate/refer restrictions unless
///   `--allow-degraded-sandbox` is passed.
/// - Opportunistically enables up to **ABI v6** (`IoctlDev` + `AbstractUnixSocket`/`Signal`
///   scoping) and emits an explicit stderr warning if the running kernel only supports
///   `PartiallyEnforced` (e.g. ABI v3–v5).
fn apply_landlock(spec: &SandboxSpec, devpts_isolated: bool) -> Result<(), LinuxSandboxError> {
    let abi = ABI::V6;
    let mut builder = Ruleset::default();
    if !spec.allow_degraded_sandbox {
        builder = builder
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(ABI::V3))
            .map_err(|e| {
                LinuxSandboxError::Setup(format!(
                    "Landlock ABI v3 (write + refer + truncate) required by default: {e} (upgrade to Linux 6.2+ or pass --allow-degraded-sandbox / --no-sandbox)"
                ))
            })?
            .set_compatibility(CompatLevel::BestEffort);
    }
    let mut ruleset = builder
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| LinuxSandboxError::Setup(format!("landlock ruleset init: {e}")))?
        .scope(Scope::from_all(abi))
        .map_err(|e| LinuxSandboxError::Setup(format!("landlock scope init: {e}")))?
        .create()
        .map_err(|e| LinuxSandboxError::Setup(format!("landlock ruleset create: {e}")))?;

    // Read-only access across `/` (host credentials/sockets are masked via CLONE_NEWNS).
    let root_fd = PathFd::new("/")
        .map_err(|e| LinuxSandboxError::Setup(format!("landlock open '/': {e}")))?;
    ruleset = ruleset
        .add_rule(PathBeneath::new(root_fd, AccessFs::from_read(abi)))
        .map_err(|e| LinuxSandboxError::Setup(format!("landlock root read rule: {e}")))?;

    // Required writable roots (workspace, ephemeral session temp dir, and optional persistent agent state dir).
    let mut required_writable: Vec<&PathBuf> = vec![&spec.workspace_dir, &spec.session_tmp_dir];
    if let Some(state_dir) = &spec.agent_state_dir {
        required_writable.push(state_dir);
    }
    for path in required_writable {
        let fd = PathFd::new(path).map_err(|e| {
            LinuxSandboxError::Setup(format!("landlock open '{}': {e}", path.display()))
        })?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, AccessFs::from_all(abi)))
            .map_err(|e| {
                LinuxSandboxError::Setup(format!(
                    "landlock write rule for '{}': {e}",
                    path.display()
                ))
            })?;
    }

    // Optional terminal/null devices and extra user-configured writable paths.
    // ONLY grant write access to `/dev/pts` and `/dev/ptmx` when a fresh private `devpts`
    // (`newinstance`) was mounted — NEVER expose host terminals in `/dev/pts/*`!
    let home = std::env::var("HOME").ok();
    let mut optional_writable: Vec<PathBuf> = vec![
        PathBuf::from("/dev/null"),
        PathBuf::from("/dev/zero"),
        PathBuf::from("/dev/tty"),
    ];
    if devpts_isolated {
        optional_writable.push(PathBuf::from("/dev/pts"));
        optional_writable.push(PathBuf::from("/dev/ptmx"));
    }
    for w in &spec.filesystem.writable {
        let p = resolve_sandbox_path(w, &spec.workspace_dir, home.as_deref());
        if p != spec.workspace_dir && p != spec.session_tmp_dir && !optional_writable.contains(&p) {
            optional_writable.push(p);
        }
    }

    for path in optional_writable {
        if let Ok(fd) = PathFd::new(&path) {
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, AccessFs::from_all(abi)))
                .map_err(|e| {
                    LinuxSandboxError::Setup(format!(
                        "landlock write rule for '{}': {e}",
                        path.display()
                    ))
                })?;
        }
    }

    let status = ruleset
        .restrict_self()
        .map_err(|e| LinuxSandboxError::Setup(format!("landlock restrict_self: {e}")))?;

    match status.ruleset {
        RulesetStatus::FullyEnforced => {}
        RulesetStatus::PartiallyEnforced => {
            if spec.allow_degraded_sandbox {
                eprintln!(
                    "[airlock-sandbox] WARNING: Landlock LSM is only partially enforced on this kernel (--allow-degraded-sandbox is set)."
                );
            } else {
                eprintln!(
                    "[airlock-sandbox] warning: Landlock partially enforced (ABI v3+ write/refer/truncate confinement active, but host kernel lacks ABI v6 IoctlDev/Scope; network/PID/Unix-socket isolation remains enforced via namespaces + seccomp)."
                );
            }
        }
        RulesetStatus::NotEnforced => {
            fail_or_degrade(
                spec.allow_degraded_sandbox,
                "Landlock LSM kernel enforcement (CONFIG_SECURITY_LANDLOCK)",
                "kernel returned RulesetStatus::NotEnforced",
            )?;
        }
    }

    Ok(())
}

/// Applies a seccomp-bpf filter denying:
/// - High-risk host/kernel introspection and mount/namespace escape syscalls
/// - Terminal input injection ioctls (`TIOCSTI` `0x5412` and `TIOCLINUX` `0x541C`, checked as 32-bit `Dword`)
/// - New `AF_UNIX` sockets (`socket(AF_UNIX, ...)`) unless `filesystem.allow_unix_sockets` is true
///   (anonymous `socketpair` remains allowed so Node/Python/Rust/git/stdio MCP keep working while
///   blocking host Unix sockets in `$HOME` such as 1Password or Docker Desktop) (SPEC S6, S11).
fn apply_seccomp(spec: &SandboxSpec) -> Result<(), LinuxSandboxError> {
    const TIOCLINUX_IOCTL: u64 = 0x541C;

    #[cfg(target_arch = "x86_64")]
    let (arch, blocked): (TargetArch, &[i64]) = (
        TargetArch::x86_64,
        &[
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_bpf,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_userfaultfd,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
        ],
    );

    #[cfg(target_arch = "aarch64")]
    let (arch, blocked): (TargetArch, &[i64]) = (
        TargetArch::aarch64,
        &[
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_bpf,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_userfaultfd,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
        ],
    );

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = spec;
        return Ok(());
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
        for &syscall in blocked {
            rules.insert(syscall, vec![]);
        }

        // Block TIOCSTI (0x5412) and TIOCLINUX (0x541C) terminal command-injection ioctls.
        // Match arg 1 (`cmd`) as Dword (low 32 bits) because Linux `ksys_ioctl` truncates `cmd`
        // to `unsigned int`, preventing upper-32-bit padding bypasses.
        #[allow(clippy::unnecessary_cast)]
        let tiocsti_ioctl = libc::TIOCSTI as u64;
        let tiocsti_rule = SeccompRule::new(vec![
            SeccompCondition::new(1, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, tiocsti_ioctl)
                .map_err(|e| LinuxSandboxError::Setup(format!("seccomp TIOCSTI cond: {e}")))?,
        ])
        .map_err(|e| LinuxSandboxError::Setup(format!("seccomp TIOCSTI rule: {e}")))?;
        let tioclinux_rule = SeccompRule::new(vec![
            SeccompCondition::new(
                1,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Eq,
                TIOCLINUX_IOCTL,
            )
            .map_err(|e| LinuxSandboxError::Setup(format!("seccomp TIOCLINUX cond: {e}")))?,
        ])
        .map_err(|e| LinuxSandboxError::Setup(format!("seccomp TIOCLINUX rule: {e}")))?;
        rules.insert(libc::SYS_ioctl, vec![tiocsti_rule, tioclinux_rule]);

        // Block creating new `AF_UNIX` sockets by default so host Unix sockets anywhere on disk
        // (e.g. `~/.1password/agent.sock`, `~/.docker/desktop/docker.sock`) are unreachable.
        // `SYS_socketpair` is separate and stays allowed for in-process/child IPC.
        if !spec.filesystem.allow_unix_sockets {
            let af_unix_rule = SeccompRule::new(vec![
                SeccompCondition::new(
                    0,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::Eq,
                    libc::AF_UNIX as u64,
                )
                .map_err(|e| LinuxSandboxError::Setup(format!("seccomp AF_UNIX cond: {e}")))?,
            ])
            .map_err(|e| LinuxSandboxError::Setup(format!("seccomp AF_UNIX rule: {e}")))?;
            rules.insert(libc::SYS_socket, vec![af_unix_rule]);
        }

        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(libc::EPERM as u32),
            arch,
        )
        .map_err(|e| LinuxSandboxError::Setup(format!("seccomp build: {e}")))?;

        let prog: BpfProgram = filter
            .try_into()
            .map_err(|e| LinuxSandboxError::Setup(format!("seccomp compile: {e}")))?;
        seccompiler::apply_filter(&prog)
            .map_err(|e| LinuxSandboxError::Setup(format!("seccomp apply: {e}")))?;
        Ok(())
    }
}

fn exec_target(command: &[String], env: &[(String, String)]) -> Result<(), LinuxSandboxError> {
    let prog = CString::new(command[0].as_str())
        .map_err(|_| LinuxSandboxError::Setup("NUL byte in command".into()))?;
    let args: Vec<CString> = command
        .iter()
        .map(|a| {
            CString::new(a.as_str())
                .map_err(|_| LinuxSandboxError::Setup("NUL byte in argument".into()))
        })
        .collect::<Result<_, _>>()?;

    // Replace process environment cleanly before `execvp`.
    // SAFETY: Single-threaded process immediately prior to `execvp`.
    unsafe {
        for (k, _) in std::env::vars() {
            std::env::remove_var(k);
        }
        for (k, v) in env {
            std::env::set_var(k, v);
        }
    }

    let err = nix::unistd::execvp(&prog, &args).unwrap_err();
    Err(LinuxSandboxError::Nix(err))
}

fn set_cloexec(fd: RawFd, cloexec: bool) -> Result<(), LinuxSandboxError> {
    // SAFETY: Standard `fcntl(F_GETFD / F_SETFD)` on a valid fd.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags < 0 {
            return Err(LinuxSandboxError::Io(std::io::Error::last_os_error()));
        }
        let new_flags = if cloexec {
            flags | libc::FD_CLOEXEC
        } else {
            flags & !libc::FD_CLOEXEC
        };
        if libc::fcntl(fd, libc::F_SETFD, new_flags) < 0 {
            return Err(LinuxSandboxError::Io(std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

fn set_pdeathsig_sigkill() {
    // SAFETY: Standard process-local prctl call.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
    }
}
