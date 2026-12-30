//! Standalone offline Ed25519 keyfile generator (`keygen`).

#![deny(clippy::unwrap_used, clippy::expect_used)]

use clap::Parser;
use nym_blind_cli::offline::{cmd_keygen, KeygenArgs};

#[derive(Debug, Parser)]
#[command(
    name = "keygen",
    version,
    about = "Generate an Ed25519 identity or authority keypair JSON file"
)]
struct Cli {
    #[command(flatten)]
    keygen: KeygenArgs,
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = cmd_keygen(cli.keygen) {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_cli_accepts_label_and_out() {
        let parsed =
            Cli::try_parse_from(["keygen", "--label", "auth1", "--out", "keys/auth1.key.json"]);
        assert!(parsed.is_ok());
        if let Ok(cli) = parsed {
            assert_eq!(cli.keygen.label.as_deref(), Some("auth1"));
            assert_eq!(
                cli.keygen.out.as_deref(),
                Some(std::path::Path::new("keys/auth1.key.json"))
            );
        }
    }
}
