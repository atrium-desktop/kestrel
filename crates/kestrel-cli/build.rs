// SPDX-License-Identifier: LGPL-2.1-or-later

//! Non-invasive build-time shell completion generation for `kestrel`.
//!
//! Generates `bash`, `zsh`, and `fish` completion scripts into `OUT_DIR` on
//! every build, and additionally into `$KESTREL_GEN_COMPLETIONS_DIR` when set
//! (used by `Makefile` during `make build` / `make install`).

use std::env;
use std::fs;
use std::path::PathBuf;

use clap::CommandFactory;
use clap_complete::Shell;

#[allow(dead_code)]
#[path = "src/cli.rs"]
mod cli;

fn main() {
    println!("cargo:rerun-if-changed=src/cli.rs");
    println!("cargo:rerun-if-env-changed=KESTREL_GEN_COMPLETIONS_DIR");

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR set by cargo"));
    generate_all(&out_dir);

    if let Some(dir) = env::var_os("KESTREL_GEN_COMPLETIONS_DIR")
        && !dir.is_empty()
    {
        let target = PathBuf::from(dir);
        fs::create_dir_all(&target).expect("create KESTREL_GEN_COMPLETIONS_DIR");
        generate_all(&target);
    }
}

fn generate_all(dir: &std::path::Path) {
    let mut cmd = cli::Cli::command();
    for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
        clap_complete::generate_to(shell, &mut cmd, "kestrel", dir)
            .expect("generate shell completions");
    }
}
