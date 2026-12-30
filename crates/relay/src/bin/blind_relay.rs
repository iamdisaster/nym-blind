//! Standard CLI for a standalone RAM-only Blind Relay node (`blind_relay`).

#![deny(clippy::unwrap_used, clippy::expect_used)]

use clap::Parser;
use relay::cli::{cmd_relay, prepare_relay, CliNymMode, RelayArgs};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "blind_relay",
    version,
    about = "Run a standalone RAM-only Blind Relay node on the live Nym mixnet"
)]
struct Cli {
    /// Increase log verbosity (`RUST_LOG` overrides this when set).
    #[arg(long, short, global = true)]
    verbose: bool,

    /// Nym mixnet runtime profile (`nym-default` or `nym-development`) [default: nym-default] [env: NYM_MIXNET_MODE].
    #[arg(long = "nym-mode", global = true, value_enum)]
    nym_mode: Option<CliNymMode>,

    #[command(flatten)]
    relay: RelayArgs,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    let default_level = if cli.verbose { "debug" } else { "warn" };
    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .try_init();

    let result = match prepare_relay(cli.relay, cli.nym_mode.map(Into::into)) {
        Ok((relay, mode)) => cmd_relay(relay, mode).await,
        Err(e) => Err(e),
    };

    if let Err(err) = result {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blind_relay_cli_defaults_to_nym_default_and_accepts_relay_flags() {
        let parsed = Cli::try_parse_from([
            "blind_relay",
            "--epoch-id",
            "1",
            "--pow-base-bits",
            "8",
            "--nym-mode",
            "nym-development",
        ]);
        assert!(parsed.is_ok());
        if let Ok(cli) = parsed {
            assert_eq!(cli.relay.epoch_id, Some(1));
            assert_eq!(cli.relay.pow_base_bits, Some(8));
            assert_eq!(cli.nym_mode, Some(CliNymMode::NymDevelopment));
        }
    }

    #[test]
    fn blind_relay_cli_accepts_from_config() {
        let parsed =
            Cli::try_parse_from(["blind_relay", "--from-config", "blind_relay.example.json"]);
        assert!(parsed.is_ok());
        if let Ok(cli) = parsed {
            assert_eq!(
                cli.relay.from_config.as_deref(),
                Some(std::path::Path::new("blind_relay.example.json"))
            );
            assert_eq!(cli.relay.gateway, None);
            assert_eq!(cli.nym_mode, None);
        }
    }
}
