//! Standalone offline M-of-N topology signature merger (`merge_topology`).

#![deny(clippy::unwrap_used, clippy::expect_used)]

use clap::Parser;
use nym_blind_cli::offline::{cmd_merge_topology, MergeTopologyArgs};

#[derive(Debug, Parser)]
#[command(
    name = "merge_topology",
    version,
    about = "Merge parallel authority signatures from multiple manifest files into one canonical topology JSON"
)]
struct Cli {
    #[command(flatten)]
    merge: MergeTopologyArgs,
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = cmd_merge_topology(cli.merge) {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
