//! Post-run workspace persistence audit (SPEC S11).
//!
//! Snapshots metadata/contents of sensitive build and CI auto-exec files before
//! launching the agent and warns if any were created or modified during a
//! `LOCKED_DOWN` session.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const WATCHED_FILES: &[&str] = &[
    "package.json",
    "build.rs",
    "Makefile",
    "Cargo.toml",
    "pyproject.toml",
    ".envrc",
    ".mcp.json",
    ".vscode/tasks.json",
    ".vscode/settings.json",
    ".claude/settings.json",
    ".git/config",
];

pub struct PersistenceSnapshot {
    workspace: PathBuf,
    before: BTreeMap<PathBuf, Vec<u8>>,
}

impl PersistenceSnapshot {
    pub fn capture(workspace: &Path) -> Self {
        let before = collect_watched(workspace);
        Self {
            workspace: workspace.to_path_buf(),
            before,
        }
    }

    /// Returns relative paths of watched build/CI/auto-exec files that were created
    /// or modified since `capture()`.
    pub fn diff_modified(&self) -> Vec<PathBuf> {
        let after = collect_watched(&self.workspace);
        let mut changed = Vec::new();
        for (rel, bytes) in after {
            if self.before.get(&rel) != Some(&bytes) {
                changed.push(rel);
            }
        }
        changed
    }
}

fn collect_watched(workspace: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut map = BTreeMap::new();
    for rel in WATCHED_FILES {
        let full = workspace.join(rel);
        if let Ok(bytes) = fs::read(&full) {
            map.insert(PathBuf::from(rel), bytes);
        }
    }
    let wf_dir = workspace.join(".github/workflows");
    if let Ok(entries) = fs::read_dir(&wf_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file()
                && let Ok(bytes) = fs::read(&p)
                && let Ok(rel) = p.strip_prefix(workspace)
            {
                map.insert(rel.to_path_buf(), bytes);
            }
        }
    }
    map
}
