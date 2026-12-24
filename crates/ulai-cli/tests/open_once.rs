// SPDX-FileCopyrightText: 2026 The ULAI contributors
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! SPEC §3.5: the file is opened once, and everything, including the
//! signature digest, is read through that one open file. Otherwise the file
//! could be swapped between the signature check and the content read, and
//! `authenticated` would describe bytes ULAI never showed.

use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/appimage")
        .join(name)
}

/// How many times `cmd` opens `file` itself (open, openat, openat2).
fn opens(strace: &Path, cmd: &str, file: &Path) -> usize {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("trace");
    let out = Command::new(strace)
        .args(["-f", "-qq", "-e", "trace=open,openat,openat2", "-o"])
        .arg(&log)
        .arg(env!("CARGO_BIN_EXE_ulai"))
        .arg(cmd)
        .arg(file)
        .output()
        .unwrap();
    assert!(out.status.code().is_some(), "{cmd} was killed by a signal");
    let quoted = format!("\"{}\"", file.display());
    std::fs::read_to_string(&log)
        .unwrap()
        .lines()
        .filter(|l| l.contains(&quoted))
        .count()
}

#[test]
fn each_command_opens_the_file_once() {
    let Some(strace) = std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p)
            .map(|d| d.join("strace"))
            .find(|p| p.is_file())
    }) else {
        eprintln!("skipped open-once check: strace not installed");
        return;
    };
    // A signed ULAI file (embedded scheme) and an unsigned legacy AppImage.
    for name in ["upstream-ed25519.AppImage", "legacy-unsigned.AppImage"] {
        let file = fixture(name).canonicalize().unwrap();
        for cmd in ["verify", "inspect", "validate"] {
            assert_eq!(opens(&strace, cmd, &file), 1, "{cmd} {name}");
        }
    }
}
