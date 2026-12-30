//! Standalone offline M-of-N topology verifier (`verify_topology`).

#![deny(clippy::unwrap_used, clippy::expect_used)]

use clap::Parser;
use nym_blind_cli::offline::{cmd_verify_topology, VerifyTopologyArgs};

#[derive(Debug, Parser)]
#[command(
    name = "verify_topology",
    version,
    about = "Inspect and M-of-N verify a SignedTopologyManifest JSON"
)]
struct Cli {
    #[command(flatten)]
    verify: VerifyTopologyArgs,
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = cmd_verify_topology(cli.verify) {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
