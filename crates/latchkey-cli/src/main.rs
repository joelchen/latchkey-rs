#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! `latchkey` CLI entrypoint (`cmd/latchkey/main.go`).

use clap::Parser;
use latchkey_cli::{Cli, execute};

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match execute(cli).await {
        Ok(output) => {
            print!("{output}");
        }
        Err(err) => {
            eprintln!("latchkey: {err}");
            std::process::exit(1);
        }
    }
}
