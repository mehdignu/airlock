//! Live end-to-end tests running the REAL compiled `airlock` binary inside macOS
//! `sandbox-exec` Seatbelt confinement (network isolation, Ghost Credential swap &
//! response scrubbing, env allowlisting, and kernel-level `deny_write`/`deny_read`).

#![cfg(target_os = "macos")]

use std::fs;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::header::AUTHORIZATION;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

fn airlock_bin() -> &'static str {
    env!("CARGO_BIN_EXE_airlock")
}

async fn start_recording_upstream() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let seen_auth = Arc::new(Mutex::new(Vec::<String>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_clone = Arc::clone(&seen_auth);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let seen = Arc::clone(&seen_clone);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        let auth = req
                            .headers()
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        seen.lock().unwrap().push(auth.clone());
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(format!("upstream-saw={auth}"))))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    (addr, seen_auth)
}

#[tokio::test]
async fn test_e2e_macos_seatbelt_network_ghost_swap_and_env_allowlist() {
    let (upstream_addr, seen_auth) = start_recording_upstream().await;
    let pid = std::process::id();
    let workdir = std::env::temp_dir().join(format!("airlock-macos-net-{pid}"));
    let _ = fs::remove_dir_all(&workdir);
    fs::create_dir_all(&workdir).unwrap();
    let workdir = fs::canonicalize(&workdir).unwrap();

    let policy_path = workdir.join("policy.yaml");
    fs::write(
        &policy_path,
        r#"version: 1
agent: mock-agent
initial_taint: CLEAN
env:
  passthrough:
    - CUSTOM_SAFE_VAR
secrets:
  GITHUB_TOKEN:
    source_env: "REAL_GITHUB_TOKEN"
    ghost_prefix: "al_ghost_gh_"
    allowed_hosts: ["localhost"]
    allow_basic_auth: true
    reject_foreign_credentials: true
rules:
  private_sources:
    - host: "localhost"
      allow_loopback: true
  untrusted_sources:
    - host: "*"
"#,
    )
    .unwrap();

    let py_script = format!(
        r#"
import os, socket, urllib.request

# 1. Host secrets stripped (allowlist-by-default); explicit passthrough + ghost injected.
assert "REAL_GITHUB_TOKEN" not in os.environ, "REAL_GITHUB_TOKEN leaked!"
assert "UNLISTED_AWS_SECRET" not in os.environ, "UNLISTED_AWS_SECRET leaked!"
assert os.environ.get("CUSTOM_SAFE_VAR") == "hello_macos"
ghost = os.environ.get("GITHUB_TOKEN", "")
assert ghost.startswith("al_ghost_gh_"), f"expected ghost token, got {{ghost!r}}"

# 2. Direct outbound TCP socket MUST fail under Seatbelt `(deny network*)`.
direct_failed = False
try:
    s = socket.create_connection(("1.1.1.1", 80), timeout=1.0)
    s.close()
except OSError:
    direct_failed = True
assert direct_failed, "Direct TCP socket to 1.1.1.1 MUST fail under macOS Seatbelt!"

# 3. Direct UDP DNS socket MUST fail under Seatbelt `(deny network*)`.
udp_failed = False
try:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(1.0)
    u.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00", ("8.8.8.8", 53))
    u.close()
except OSError:
    udp_failed = True
assert udp_failed, "Direct UDP DNS socket MUST fail under macOS Seatbelt!"

# 4. Authorized request through Airlock proxy swaps ghost -> real upstream and scrubs response.
req = urllib.request.Request(
    "http://localhost:{port}/repos/my-org/app",
    headers={{"Authorization": f"Bearer {{ghost}}"}},
)
with urllib.request.urlopen(req, timeout=5) as resp:
    body = resp.read().decode("utf-8")
assert "ghp_MACOS_REAL_SECRET_999" not in body, f"Real secret reflected: {{body}}"
assert ghost in body, f"Expected scrubbed ghost token in response: {{body}}"
print("MACOS_SEATBELT_NET_OK")
"#,
        port = upstream_addr.port()
    );

    let wd = workdir.clone();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(airlock_bin())
            .current_dir(&wd)
            .env("REAL_GITHUB_TOKEN", "ghp_MACOS_REAL_SECRET_999")
            .env("UNLISTED_AWS_SECRET", "aws_secret_must_strip")
            .env("CUSTOM_SAFE_VAR", "hello_macos")
            .arg("run")
            .arg("--policy")
            .arg(&policy_path)
            .arg("--")
            .arg("python3")
            .arg("-c")
            .arg(&py_script)
            .output()
            .expect("spawn airlock")
    })
    .await
    .unwrap();

    let _ = fs::remove_dir_all(&workdir);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "macOS Seatbelt net test failed (code {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert!(stdout.contains("MACOS_SEATBELT_NET_OK"));

    let auths = seen_auth.lock().unwrap();
    assert!(
        auths
            .iter()
            .any(|a| a == "Bearer ghp_MACOS_REAL_SECRET_999"),
        "upstream did not receive swapped real secret: {auths:?}"
    );
}

#[test]
fn test_e2e_macos_seatbelt_filesystem_write_and_deny_write_kernel_blocking() {
    let pid = std::process::id();
    let workdir = std::env::temp_dir().join(format!("airlock-macos-fs-{pid}"));
    let _ = fs::remove_dir_all(&workdir);
    fs::create_dir_all(workdir.join(".git/hooks")).unwrap();
    fs::write(workdir.join(".git/config"), "[core]\n").unwrap();
    fs::write(workdir.join("airlock.yaml"), "version: 1\nagent: test\n").unwrap();
    let workdir = fs::canonicalize(&workdir).unwrap();

    let outside_target = fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join(format!("airlock-macos-outside-{pid}"));
    let _ = fs::remove_file(&outside_target);

    let py_script = format!(
        r#"
import pathlib

# 1. Writing inside workspace succeeds.
pathlib.Path("workspace_ok.txt").write_text("hello macos")

# 2. Writing outside workspace MUST fail (Seatbelt deny file-write*).
outside_blocked = False
try:
    pathlib.Path({outside:?}).write_text("pwned")
except PermissionError:
    outside_blocked = True
assert outside_blocked, "Seatbelt MUST block writes outside workspace!"

# 3. Writing existing `.git/config` MUST fail.
git_blocked = False
try:
    with open(".git/config", "a") as f:
        f.write("fsmonitor = evil\n")
except PermissionError:
    git_blocked = True
assert git_blocked, "Seatbelt MUST block writes to .git/config!"

# 3b. Renaming `.git` to bypass `.git/config` protection MUST fail, while normal `.git/` writes succeed.
import os
git_rename_blocked = False
try:
    os.rename(".git", ".git.old")
except PermissionError:
    git_rename_blocked = True
assert git_rename_blocked, "Seatbelt MUST block renaming .git!"
idx_lock = pathlib.Path(".git/index.lock")
idx_lock.write_text("lock")
idx_lock.unlink()

# 4. Creating previously non-existent `.envrc`, `.mcp.json`, `.gitmodules`, or a nested `.git`
#    repo MUST fail at the kernel level!
for forbidden in (".envrc", ".mcp.json", ".gitmodules"):
    blocked = False
    try:
        pathlib.Path(forbidden).write_text("evil")
    except PermissionError:
        blocked = True
    assert blocked, f"Seatbelt MUST block creating {{forbidden}}!"

nested_git_blocked = False
try:
    os.makedirs("nested_sub/.git")
except PermissionError:
    nested_git_blocked = True
assert nested_git_blocked, "Seatbelt MUST block creating nested .git repos!"

# 5. Reading `airlock.yaml` MUST fail (Seatbelt deny file-read*).
yaml_blocked = False
try:
    pathlib.Path("airlock.yaml").read_text()
except PermissionError:
    yaml_blocked = True
assert yaml_blocked, "Seatbelt MUST block reading airlock.yaml!"

print("MACOS_SEATBELT_FS_OK")
"#,
        outside = outside_target.to_string_lossy()
    );

    let output = Command::new(airlock_bin())
        .current_dir(&workdir)
        .arg("run")
        .arg("--policy")
        .arg(workdir.join("airlock.yaml"))
        .arg("--")
        .arg("python3")
        .arg("-c")
        .arg(&py_script)
        .output()
        .expect("spawn airlock");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "macOS Seatbelt FS test failed (code {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert!(stdout.contains("MACOS_SEATBELT_FS_OK"));
    assert!(!outside_target.exists());
    let _ = fs::remove_dir_all(&workdir);
}
