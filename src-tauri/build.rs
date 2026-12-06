use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).current_dir("..").output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn main() {
    // Build metadata for Settings > About and diagnostics.
    let commit = git(&["rev-parse", "--short=12", "HEAD"]).unwrap_or_else(|| "unknown".into());
    let dirty = git(&["status", "--porcelain", "--untracked-files=no"]).map(|s| !s.is_empty()).unwrap_or(false);
    println!("cargo:rustc-env=SP_GIT_COMMIT={commit}{}", if dirty { "-dirty" } else { "" });
    let secs = std::env::var("SOURCE_DATE_EPOCH").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or_else(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    });
    println!("cargo:rustc-env=SP_BUILD_TIMESTAMP={secs}");
    let release = std::fs::read_to_string("../release.json").unwrap_or_default();
    let channel = release
        .split("\"channel\"")
        .nth(1)
        .and_then(|r| r.split('"').nth(1))
        .unwrap_or("dev")
        .to_string();
    println!("cargo:rustc-env=SP_RELEASE_CHANNEL={channel}");
    println!("cargo:rerun-if-changed=../release.json");
    println!("cargo:rerun-if-changed=../.git/HEAD");
    println!("cargo:rerun-if-changed=../.git/refs/heads");
    println!("cargo:rerun-if-changed=../package.json");
    tauri_build::build()
}
