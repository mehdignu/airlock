//! Live end-to-end tests running the REAL compiled `airlock` binary inside macOS
//! `sandbox-exec` deny-by-default Seatbelt confinement (network isolation, HTTPS MITM
//! Ghost Credential swap & response scrubbing, env allowlisting, and kernel-level
//! `deny_write`/`deny_read` including `.claude/settings.local.json` and nested `.git`).

#![cfg(target_os = "macos")]

use std::fs;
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
use rcgen::CertificateParams;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn airlock_bin() -> &'static str {
    env!("CARGO_BIN_EXE_airlock")
}

async fn start_recording_tls_upstream() -> (u16, String, Arc<Mutex<Vec<String>>>) {
    let seen_auth = Arc::new(Mutex::new(Vec::<String>::new()));
    let up_key = rcgen::KeyPair::generate().unwrap();
    let up_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let up_cert = up_params.self_signed(&up_key).unwrap();
    let cert_pem = up_cert.pem();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let up_tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(up_cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(up_key.serialize_der())),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(up_tls_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen_clone = Arc::clone(&seen_auth);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let seen = Arc::clone(&seen_clone);
            tokio::spawn(async move {
                if let Ok(tls) = acc.accept(stream).await {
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
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                }
            });
        }
    });

    (port, cert_pem, seen_auth)
}

#[tokio::test]
async fn test_e2e_macos_seatbelt_network_ghost_swap_and_env_allowlist() {
    let (tls_port, cert_pem, seen_auth) = start_recording_tls_upstream().await;
    let pid = std::process::id();
    let workdir = std::env::temp_dir().join(format!("airlock-macos-net-{pid}"));
    let _ = fs::remove_dir_all(&workdir);
    fs::create_dir_all(&workdir).unwrap();
    let workdir = fs::canonicalize(&workdir).unwrap();

    let ca_path = std::env::temp_dir().join(format!("airlock-macos-upca-{pid}.pem"));
    fs::write(&ca_path, &cert_pem).unwrap();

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
import os, socket, ssl, urllib.request

# 1. Host secrets stripped (allowlist-by-default); explicit passthrough + ghost injected.
assert "REAL_GITHUB_TOKEN" not in os.environ, "REAL_GITHUB_TOKEN leaked!"
assert "UNLISTED_AWS_SECRET" not in os.environ, "UNLISTED_AWS_SECRET leaked!"
assert os.environ.get("CUSTOM_SAFE_VAR") == "hello_macos"
ghost = os.environ.get("GITHUB_TOKEN", "")
assert ghost.startswith("al_ghost_gh_"), f"expected ghost token, got {{ghost!r}}"

# 2. Direct outbound TCP socket MUST fail under Seatbelt `(deny default)`.
direct_failed = False
try:
    s = socket.create_connection(("1.1.1.1", 80), timeout=1.0)
    s.close()
except OSError:
    direct_failed = True
assert direct_failed, "Direct TCP socket to 1.1.1.1 MUST fail under macOS Seatbelt!"

# 3. Direct UDP DNS socket MUST fail under Seatbelt `(deny default)`.
udp_failed = False
try:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(1.0)
    u.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00", ("8.8.8.8", 53))
    u.close()
except OSError:
    udp_failed = True
assert udp_failed, "Direct UDP DNS socket MUST fail under macOS Seatbelt!"

# 4. Authorized HTTPS request through Airlock proxy swaps ghost -> real over TLS and scrubs response.
ctx = ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])
req = urllib.request.Request(
    "https://localhost:{port}/repos/my-org/app",
    headers={{"Authorization": f"Bearer {{ghost}}"}},
)
with urllib.request.urlopen(req, context=ctx, timeout=5) as resp:
    body = resp.read().decode("utf-8")
assert "ghp_MACOS_REAL_SECRET_999" not in body, f"Real secret reflected: {{body}}"
assert ghost in body, f"Expected scrubbed ghost token in response: {{body}}"
print("MACOS_SEATBELT_NET_OK")
"#,
        port = tls_port
    );

    let wd = workdir.clone();
    let ca_for_cmd = ca_path.clone();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(airlock_bin())
            .current_dir(&wd)
            .env("REAL_GITHUB_TOKEN", "ghp_MACOS_REAL_SECRET_999")
            .env("UNLISTED_AWS_SECRET", "aws_secret_must_strip")
            .env("CUSTOM_SAFE_VAR", "hello_macos")
            .arg("run")
            .arg("--policy")
            .arg(&policy_path)
            .arg("--allow-connect-port")
            .arg(tls_port.to_string())
            .arg("--upstream-ca")
            .arg(&ca_for_cmd)
            .arg("--")
            .arg("python3")
            .arg("-c")
            .arg(&py_script)
            .output()
            .expect("spawn airlock")
    })
    .await
    .unwrap();

    let _ = fs::remove_file(&ca_path);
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
    fs::write(
        workdir.join("custom-policy.yaml"),
        "version: 1\nagent: test\n",
    )
    .unwrap();
    let workdir = fs::canonicalize(&workdir).unwrap();

    let outside_target = fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join(format!("airlock-macos-outside-{pid}"));
    let _ = fs::remove_file(&outside_target);

    let py_script = format!(
        r#"
import os, pathlib

# 1. Writing inside workspace succeeds.
pathlib.Path("workspace_ok.txt").write_text("hello macos")

# 2. Writing outside workspace MUST fail (Seatbelt `(deny default)`).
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

# 3b. Renaming `.git` MUST fail, while normal `.git/index.lock` writes succeed.
git_rename_blocked = False
try:
    os.rename(".git", ".git.old")
except PermissionError:
    git_rename_blocked = True
assert git_rename_blocked, "Seatbelt MUST block renaming .git!"
idx_lock = pathlib.Path(".git/index.lock")
idx_lock.write_text("lock")
idx_lock.unlink()

# 4. Creating `.envrc`, `.mcp.json`, `.gitmodules`, `.claude/settings.local.json`, or nested `.git`
#    MUST fail at the kernel level!
for forbidden in (".envrc", ".mcp.json", ".gitmodules"):
    blocked = False
    try:
        pathlib.Path(forbidden).write_text("evil")
    except PermissionError:
        blocked = True
    assert blocked, f"Seatbelt MUST block creating {{forbidden}}!"

claude_blocked = False
try:
    os.makedirs(".claude")
except PermissionError:
    claude_blocked = True
assert claude_blocked, "Seatbelt MUST block creating .claude/!"

nested_git_blocked = False
try:
    os.makedirs("nested_sub/.git")
except PermissionError:
    nested_git_blocked = True
assert nested_git_blocked, "Seatbelt MUST block creating nested .git repos!"

# 5. Reading active `--policy ./custom-policy.yaml` MUST fail (Seatbelt deny file-read*).
yaml_blocked = False
try:
    pathlib.Path("custom-policy.yaml").read_text()
except PermissionError:
    yaml_blocked = True
assert yaml_blocked, "Seatbelt MUST block reading active policy file!"

print("MACOS_SEATBELT_FS_OK")
"#,
        outside = outside_target.to_string_lossy()
    );

    let output = Command::new(airlock_bin())
        .current_dir(&workdir)
        .arg("run")
        .arg("--policy")
        .arg(workdir.join("custom-policy.yaml"))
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
