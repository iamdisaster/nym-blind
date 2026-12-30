//! Standalone offline M-of-N topology signer (`sign_topology`).

#![deny(clippy::unwrap_used, clippy::expect_used)]

use clap::Parser;
use nym_blind_cli::offline::{cmd_sign_topology, SignTopologyArgs};

#[derive(Debug, Parser)]
#[command(
    name = "sign_topology",
    version,
    about = "Create or co-sign an off-chain M-of-N SignedTopologyManifest JSON"
)]
struct Cli {
    #[command(flatten)]
    sign: SignTopologyArgs,
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = cmd_sign_topology(cli.sign) {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_topology_cli_accepts_relay_and_signer() {
        let parsed = Cli::try_parse_from([
            "sign_topology",
            "--epoch-id",
            "1",
            "--threshold-m",
            "2",
            "--relay",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=nym-addr",
            "--signer-key",
            "keys/auth1.key.json",
            "--out",
            "live_topology.json",
        ]);
        assert!(parsed.is_ok());
        if let Ok(cli) = parsed {
            assert_eq!(cli.sign.epoch_id, 1);
            assert_eq!(cli.sign.threshold_m, 2);
            assert_eq!(cli.sign.relays.len(), 1);
            assert_eq!(cli.sign.signer_keys.len(), 1);
        }
    }
}
