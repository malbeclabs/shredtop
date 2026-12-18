//! Build script: stamps the binary with the git commit it was built from.
//!
//! Sets `SHREDTOP_VERSION` to `<crate version> (<commit>)`, for example
//! `2.2.0 (a6d0883c1f2e)` or `2.2.0 (a6d0883c1f2e-dirty)` when tracked files
//! had uncommitted changes. Builds outside a git checkout get `unknown`.
//! Set `SHREDTOP_GIT_HASH` at build time to supply the commit yourself
//! (for example in a container build without `.git`).

use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    let s = s.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

/// True when the git checkout we see is this crate's own, not some outer
/// repository that happens to contain an unpacked source tarball.
fn in_own_checkout() -> bool {
    let (Some(top), Ok(manifest)) = (
        git(&["rev-parse", "--show-toplevel"]),
        std::env::var("CARGO_MANIFEST_DIR"),
    ) else {
        return false;
    };
    match (std::fs::canonicalize(top), std::fs::canonicalize(manifest)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=SHREDTOP_GIT_HASH");
    // Source changes can flip the dirty flag; commits and checkouts move HEAD.
    for path in ["build.rs", "Cargo.toml", "Cargo.lock", "src", "crates"] {
        println!("cargo:rerun-if-changed={path}");
    }
    for name in ["HEAD", "index", "packed-refs"] {
        if let Some(p) = git(&["rev-parse", "--git-path", name]) {
            println!("cargo:rerun-if-changed={p}");
        }
    }
    if let Some(head_ref) = git(&["symbolic-ref", "-q", "HEAD"]) {
        if let Some(p) = git(&["rev-parse", "--git-path", &head_ref]) {
            println!("cargo:rerun-if-changed={p}");
        }
    }

    let commit = match std::env::var("SHREDTOP_GIT_HASH") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => match in_own_checkout()
            .then(|| git(&["rev-parse", "--short=12", "HEAD"]))
            .flatten()
        {
            Some(hash) => {
                // Only tracked files count: untracked probe.toml or logs are not
                // part of the build.
                let dirty = git(&["status", "--porcelain", "--untracked-files=no"]).is_some();
                if dirty {
                    format!("{hash}-dirty")
                } else {
                    hash
                }
            }
            None => "unknown".to_string(),
        },
    };

    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    println!("cargo:rustc-env=SHREDTOP_GIT_HASH={commit}");
    println!("cargo:rustc-env=SHREDTOP_VERSION={version} ({commit})");
}
