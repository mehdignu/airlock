//! Host-only local control socket for `airlock kill <session_id>` (SPEC S6, L2, L3).
//!
//! Bound inside a host-only `0700` directory outside the sandbox's temp dir and
//! automatically removed on `Drop`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use airlock_proxy::{KillReason, ProxyState};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

/// Returns the host-only control directory path (masked inside the Linux mount namespace).
pub fn control_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("airlock-control");
    }
    #[cfg(unix)]
    let uid = unsafe { libc::getuid() };
    #[cfg(not(unix))]
    let uid = 0u32;
    std::env::temp_dir().join(format!("airlock-control-{uid}"))
}

pub fn control_socket_path(session_id: &str) -> PathBuf {
    control_dir().join(format!("{session_id}.sock"))
}

/// RAII guard owning the host-only control socket file.
pub struct ControlSocketGuard {
    path: PathBuf,
}

impl Drop for ControlSocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Starts the host-only control Unix socket listener for `session_id`.
pub fn start_control_socket(
    session_id: &str,
    state: Arc<ProxyState>,
) -> std::io::Result<ControlSocketGuard> {
    let dir = control_dir();
    fs::create_dir_all(&dir)?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));

    let sock_path = control_socket_path(session_id);
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path)?;
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = state.kill_token.cancelled() => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { break; };
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        let (r, mut w) = stream.into_split();
                        let mut reader = BufReader::new(r);
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.is_ok() {
                            match line.trim() {
                                "KILL" => {
                                    st.trigger_kill(KillReason::ExplicitKill);
                                    let _ = w.write_all(b"OK\n").await;
                                }
                                "STATUS" => {
                                    let snap = st.session_snapshot();
                                    if let Ok(json) = serde_json::to_string(&snap) {
                                        let _ = w.write_all(json.as_bytes()).await;
                                        let _ = w.write_all(b"\n").await;
                                    }
                                }
                                _ => {
                                    let _ = w.write_all(b"ERR unknown command\n").await;
                                }
                            }
                        }
                    });
                }
            }
        }
    });

    Ok(ControlSocketGuard { path: sock_path })
}

/// Sends `KILL` to a running local Airlock session over its host-only control socket.
pub async fn send_kill_command(session_id: &str) -> anyhow::Result<()> {
    let path = control_socket_path(session_id);
    let mut stream = UnixStream::connect(&path).await.map_err(|e| {
        anyhow::anyhow!(
            "failed to connect to Airlock session '{session_id}' at {}: {e}",
            path.display()
        )
    })?;
    stream.write_all(b"KILL\n").await?;
    let mut reader = BufReader::new(stream);
    let mut resp = String::new();
    reader.read_line(&mut resp).await?;
    if resp.trim() == "OK" {
        Ok(())
    } else {
        anyhow::bail!(
            "unexpected response from session '{session_id}': {}",
            resp.trim()
        )
    }
}
