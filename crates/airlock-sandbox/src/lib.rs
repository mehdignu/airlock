//! OS-level network, IPC, syscall, and filesystem sandbox for Airlock (SPEC S6, S11, L2).

pub mod config;
pub mod macos;

#[cfg(target_os = "linux")]
pub mod linux;

pub use config::{DANGEROUS_HOST_ENV_VARS, SandboxSpec, build_child_env, expand_tilde};
pub use macos::generate_seatbelt_profile;
