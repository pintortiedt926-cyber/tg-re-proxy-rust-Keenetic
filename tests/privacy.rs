//! Privacy, safety, and CLI sanitization regression tests
//! (porting upstream `tests/test_privacy.py` to Rust).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn runtime_has_no_unsafe_peer_addr_analytics_or_webui() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let src_dir = manifest_dir.join("src");

    for forbidden in ["stats.rs", "network_debug.rs", "web.rs", "update.rs"] {
        assert!(
            !src_dir.join(forbidden).exists(),
            "forbidden module exists: {forbidden}"
        );
    }

    let lib_rs = fs::read_to_string(src_dir.join("lib.rs")).unwrap();
    let main_rs = fs::read_to_string(src_dir.join("main.rs")).unwrap();
    assert!(lib_rs.contains("#![forbid(unsafe_code)]"));
    assert!(main_rs.contains("#![forbid(unsafe_code)]"));

    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    assert!(!files.is_empty());

    for path in files {
        let text = fs::read_to_string(&path).unwrap();
        let rel = path.strip_prefix(manifest_dir).unwrap();
        assert!(
            !text.contains("unsafe {") && !text.contains("unsafe fn "),
            "unsafe code found in {}",
            rel.display()
        );
        assert!(
            !text.contains(".peer_addr("),
            "peer_addr() call forbidden for client privacy in {}",
            rel.display()
        );
        assert!(
            !text.contains("OpenOptions"),
            "unexpected persistent file writing in {}",
            rel.display()
        );
        assert!(
            !text.contains("sprinthost.ru"),
            "unverified SNI fronting domain must not exist in {}",
            rel.display()
        );
        assert!(
            !text.contains("danger_accept_invalid"),
            "weakened TLS verification forbidden in {}",
            rel.display()
        );
    }
}

#[test]
fn cli_entrypoint_never_emits_sensitive_addresses_or_urls() {
    let bin = env!("CARGO_BIN_EXE_tg-re-proxy-rs");
    let output = Command::new(bin)
        .env("TG_RE_PROXY_HOST", "192.0.2.123-bad-host")
        .env("TG_RE_PROXY_SOCKS", "https://private.example.invalid:1080")
        .env("TG_RE_PROXY_DEBUG", "1")
        .output()
        .expect("spawn tg-re-proxy-rs");

    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        "Unable to start proxy; check the configuration and listener.\n"
    );
    assert!(!stderr.contains("192.0.2.123"));
    assert!(!stderr.contains("private.example.invalid"));
}

#[test]
fn cli_check_config_validates_example_file() {
    let bin = env!("CARGO_BIN_EXE_tg-re-proxy-rs");
    let example = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("config")
        .join("tg-re-proxy-rs.env.example");
    let output = Command::new(bin)
        .arg("--config")
        .arg(&example)
        .arg("--check-config")
        .output()
        .expect("run --check-config");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("configuration valid"));
    assert!(stdout.contains("cf_domains=0"));
    assert!(stdout.contains("socks=false"));
}

#[test]
fn cli_version_prints_cleanly() {
    let bin = env!("CARGO_BIN_EXE_tg-re-proxy-rs");
    let output = Command::new(bin).arg("--version").output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.starts_with("tg-re-proxy-rs "));
}
