//! Linux unprivileged OS sandbox:
//! - `CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWIPC` (SPEC S6, S11)
//! - Inherited `SCM_RIGHTS` loopback-to-host-proxy bridge (zero exposed host socket paths)
//! - Host process `PR_SET_DUMPABLE(0)` (blocks `/proc/<airlock>/mem` & `ptrace`)
//! - Fresh `/proc` mount + masked host IPC sockets & credential stores
//! - Landlock LSM write confinement (workspace + ephemeral session temp dir only)
//! - Minimal `seccomp-bpf` filter blocking `ptrace`, `process_vm_*`, `bpf`, `keyctl`, etc.

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{IoSlice, IoSliceMut, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use landlock::{
    ABI, Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
};
use nix::mount::{MsFlags, mount};
use nix::sched::{CloneFlags, unshare};
use nix::sys::signal::{Signal, kill};
use nix::sys::socket::{
    AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType, recvmsg,
    sendmsg, socketpair,
};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, Pid, fork, getgid, getuid};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};
use thiserror::Error;

use crate::config::{SandboxSpec, build_child_env, expand_tilde};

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
    // 1. Mount namespace isolation: make mounts private, mount fresh `/proc`, mask host sockets,
    //    hide host credential stores, and lock down sensitive workspace config files (SPEC S6, S11).
    setup_mount_namespace(spec)?;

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
            apply_landlock(spec)?;

            // Apply minimal seccomp-bpf syscall filter (SPEC S6).
            apply_seccomp()?;

            // Build sanitized child environment and exec target agent.
            let child_env = build_child_env(spec, bridge_port, std::env::vars());
            exec_target(&spec.command, &child_env)?;
            unreachable!()
        }
    }
}

fn setup_mount_namespace(spec: &SandboxSpec) -> Result<(), LinuxSandboxError> {
    // Prevent mount propagation back to host namespace.
    let _ = mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    );

    // Mount fresh `/proc` reflecting only our isolated PID namespace (blocks host `/proc/<airlock>`).
    // Fallback via a temporary mountpoint handles kernels where `/proc` has locked submounts.
    if mount(
        Some("proc"),
        "/proc",
        Some("proc"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        None::<&str>,
    )
    .is_err()
    {
        let tmp_proc = spec.session_tmp_dir.join(".airlock-proc");
        let _ = fs::create_dir_all(&tmp_proc);
        if mount(
            Some("proc"),
            &tmp_proc,
            Some("proc"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            None::<&str>,
        )
        .is_ok()
        {
            let _ = mount(
                Some(&tmp_proc),
                "/proc",
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            );
        }
    }

    // Empty read-only tmpfs directory used to mask sensitive host directories.
    let empty_mask_dir = spec.session_tmp_dir.join(".airlock-mask");
    let _ = fs::create_dir_all(&empty_mask_dir);
    let _ = mount(
        Some("tmpfs"),
        &empty_mask_dir,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        Some("size=4k,mode=0000"),
    );

    // Mask host IPC sockets, resolvers, and Airlock's own host-only control dir (SPEC S6, S11).
    let uid = getuid().as_raw();
    let mut mask_paths: Vec<PathBuf> = vec![
        PathBuf::from("/var/run/docker.sock"),
        PathBuf::from("/run/docker.sock"),
        PathBuf::from("/run/systemd/resolve"),
        PathBuf::from("/run/dbus"),
        PathBuf::from("/var/run/dbus"),
        PathBuf::from("/var/run/nscd"),
        std::env::temp_dir().join(format!("airlock-control-{uid}")),
        PathBuf::from(format!("/tmp/airlock-control-{uid}")),
    ];
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let xdg_path = PathBuf::from(xdg);
        if xdg_path != spec.session_tmp_dir && !spec.session_tmp_dir.starts_with(&xdg_path) {
            mask_paths.push(xdg_path);
        }
    }

    // Mask host credential directories/files (`deny_read`, SPEC S11).
    let home = std::env::var("HOME").ok();
    for entry in &spec.filesystem.deny_read {
        mask_paths.push(expand_tilde(entry, home.as_deref()));
    }

    for p in mask_paths {
        mask_path(&p, &empty_mask_dir);
    }

    // Protect sensitive workspace files (`deny_write`, SPEC S11):
    // bind-mount read-only (or mask `airlock.yaml` completely if present).
    for entry in &spec.filesystem.deny_write {
        let target = if entry.starts_with('~') {
            expand_tilde(entry, home.as_deref())
        } else if Path::new(entry).is_absolute() {
            PathBuf::from(entry)
        } else {
            spec.workspace_dir.join(entry)
        };
        if !target.exists() {
            continue;
        }
        if entry == "airlock.yaml" {
            mask_path(&target, &empty_mask_dir);
        } else {
            make_path_readonly_bind(&target);
        }
    }

    Ok(())
}

fn mask_path(target: &Path, empty_mask_dir: &Path) {
    let Ok(meta) = fs::symlink_metadata(target) else {
        return;
    };
    let src: &Path = if meta.is_dir() {
        empty_mask_dir
    } else {
        Path::new("/dev/null")
    };
    if mount(
        Some(src),
        target,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .is_ok()
    {
        let flags = existing_locked_mount_flags(target)
            | MsFlags::MS_BIND
            | MsFlags::MS_REMOUNT
            | MsFlags::MS_RDONLY;
        let _ = mount(None::<&str>, target, None::<&str>, flags, None::<&str>);
    }
}

fn make_path_readonly_bind(target: &Path) {
    if mount(
        Some(target),
        target,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .is_ok()
    {
        let flags = existing_locked_mount_flags(target)
            | MsFlags::MS_BIND
            | MsFlags::MS_REMOUNT
            | MsFlags::MS_RDONLY;
        let _ = mount(None::<&str>, target, None::<&str>, flags, None::<&str>);
    }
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

/// Applies Landlock LSM rules restricting filesystem writes strictly to `workspace_dir` +
/// `session_tmp_dir` + `/dev/null` + `/dev/tty` + `/dev/pts` while permitting read-only access
/// to `/` (sensitive paths are already masked inside our mount namespace) (SPEC S11).
fn apply_landlock(spec: &SandboxSpec) -> Result<(), LinuxSandboxError> {
    let abi = ABI::V5;
    let mut ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| LinuxSandboxError::Setup(format!("landlock ruleset init: {e}")))?
        .create()
        .map_err(|e| LinuxSandboxError::Setup(format!("landlock ruleset create: {e}")))?;

    // Read-only access across `/` (host credentials/sockets are masked via CLONE_NEWNS).
    if let Ok(root_fd) = PathFd::new("/") {
        ruleset = ruleset
            .add_rule(PathBeneath::new(root_fd, AccessFs::from_read(abi)))
            .map_err(|e| LinuxSandboxError::Setup(format!("landlock root read rule: {e}")))?;
    }

    // Write access ONLY to workspace, session temp dir, and standard terminal/null devices.
    let home = std::env::var("HOME").ok();
    let mut writable_paths: Vec<PathBuf> = vec![
        spec.workspace_dir.clone(),
        spec.session_tmp_dir.clone(),
        PathBuf::from("/dev/null"),
        PathBuf::from("/dev/zero"),
        PathBuf::from("/dev/tty"),
        PathBuf::from("/dev/pts"),
    ];
    for w in &spec.filesystem.writable {
        let p = if w.starts_with('~') {
            expand_tilde(w, home.as_deref())
        } else if Path::new(w).is_absolute() {
            PathBuf::from(w)
        } else {
            spec.workspace_dir.join(w)
        };
        if !writable_paths.contains(&p) {
            writable_paths.push(p);
        }
    }

    for path in writable_paths {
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

    ruleset
        .restrict_self()
        .map_err(|e| LinuxSandboxError::Setup(format!("landlock restrict_self: {e}")))?;
    Ok(())
}

/// Applies a minimal seccomp-bpf filter denying high-risk host/kernel introspection syscalls (SPEC S6).
fn apply_seccomp() -> Result<(), LinuxSandboxError> {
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
        ],
    );

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return Ok(());

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let mut rules: BTreeMap<i64, Vec<seccompiler::SeccompRule>> = BTreeMap::new();
        for &syscall in blocked {
            rules.insert(syscall, vec![]);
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
