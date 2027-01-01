//! Production CLI (`nym-blind`) for `nym-blind-transport` on the live Nym mixnet (`nym-sdk 4.0`).

#![deny(clippy::unwrap_used, clippy::expect_used)]

use clap::{Parser, Subcommand};
use nym_blind_cli::commands::{cmd_dial, cmd_listen, DialArgs, ListenArgs};
use nym_blind_cli::discover::{
    cmd_announce_line, cmd_discover_topology, AnnounceLineArgs, DiscoverTopologyArgs,
};
use nym_blind_cli::live_smoke::{run_live_smoke, LiveSmokeArgs};
use nym_blind_cli::nym_mode::{resolve_nym_mode, CliNymMode};
use nym_blind_cli::offline::{
    cmd_keygen, cmd_merge_topology, cmd_pubkey, cmd_sign_topology, cmd_verify_topology, KeygenArgs,
    MergeTopologyArgs, PubkeyArgs, SignTopologyArgs, VerifyTopologyArgs,
};
use nym_blind_cli::tunnel::{cmd_expose, cmd_forward, ExposeArgs, ForwardArgs};
use relay::cli::{cmd_relay, RelayArgs};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "nym-blind",
    version,
    about = "Mutually anonymous P2P blind transport & TCP tunnel over the live Nym mixnet"
)]
struct Cli {
    /// Increase log verbosity (`RUST_LOG` overrides this when set).
    #[arg(long, short, global = true)]
    verbose: bool,

    /// Nym mixnet runtime profile (`nym-default` or `nym-development`) [default: nym-default] [env: NYM_MIXNET_MODE].
    #[arg(long = "nym-mode", global = true, value_enum)]
    nym_mode: Option<CliNymMode>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run a self-contained live Nym mixnet smoke test (4 relays + Anna + John + 32 KiB echo).
    LiveSmoke(LiveSmokeArgs),
    /// Run a standalone RAM-only Blind Relay node on the live Nym mixnet.
    #[command(visible_alias = "blind-relay", alias = "blind_relay")]
    Relay(RelayArgs),
    /// Listen for incoming BlindStream connections on the live Nym mixnet.
    Listen(ListenArgs),
    /// Dial a remote PeerId over BlindStream on the live Nym mixnet.
    Dial(DialArgs),
    /// Expose a local TCP service anonymously over a multiplexed BlindStream (like Tor Onion Services).
    Expose(ExposeArgs),
    /// Forward a local TCP port to a remote PeerId over a multiplexed long-lived BlindStream.
    Forward(ForwardArgs),
    /// Generate an Ed25519 identity or authority keypair JSON file.
    Keygen(KeygenArgs),
    /// Print the 64-character hex public PeerId / authority pubkey of a keyfile JSON.
    Pubkey(PubkeyArgs),
    /// Create, draft, or co-sign an off-chain M-of-N SignedTopologyManifest JSON.
    SignTopology(SignTopologyArgs),
    /// Merge partial/parallel authority signatures from multiple manifest files into one canonical topology JSON.
    MergeTopology(MergeTopologyArgs),
    /// Inspect and M-of-N verify a SignedTopologyManifest JSON (prints canonical BLAKE3 fingerprint).
    VerifyTopology(VerifyTopologyArgs),
    /// Experimental: discover an unsigned topology from Nyx epochs and Nym Node announcements. Not usable on live mainnet yet.
    #[command(visible_alias = "discover")]
    DiscoverTopology(DiscoverTopologyArgs),
    /// Print the `nym-blind:<epoch>=<nym_addr>` line for a Nym Node `description.toml`.
    AnnounceLine(AnnounceLineArgs),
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

    let result = match cli.command {
        Command::LiveSmoke(args) => match resolve_nym_mode(cli.nym_mode) {
            Ok(mode) => run_live_smoke(args, mode).await,
            Err(e) => Err(e),
        },
        Command::Relay(args) => {
            match relay::cli::prepare_relay(args, cli.nym_mode.map(Into::into)) {
                Ok((args, mode)) => cmd_relay(args, mode).await,
                Err(e) => Err(e),
            }
        }
        Command::Listen(args) => match resolve_nym_mode(cli.nym_mode) {
            Ok(mode) => cmd_listen(args, mode).await,
            Err(e) => Err(e),
        },
        Command::Dial(args) => match resolve_nym_mode(cli.nym_mode) {
            Ok(mode) => cmd_dial(args, mode).await,
            Err(e) => Err(e),
        },
        Command::Expose(args) => match resolve_nym_mode(cli.nym_mode) {
            Ok(mode) => cmd_expose(args, mode).await,
            Err(e) => Err(e),
        },
        Command::Forward(args) => match resolve_nym_mode(cli.nym_mode) {
            Ok(mode) => cmd_forward(args, mode).await,
            Err(e) => Err(e),
        },
        Command::Keygen(args) => cmd_keygen(args),
        Command::Pubkey(args) => cmd_pubkey(args),
        Command::SignTopology(args) => cmd_sign_topology(args),
        Command::MergeTopology(args) => cmd_merge_topology(args),
        Command::VerifyTopology(args) => cmd_verify_topology(args),
        Command::DiscoverTopology(args) => cmd_discover_topology(args).await,
        Command::AnnounceLine(args) => cmd_announce_line(args).await,
    };

    if let Err(err) = result {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nym_blind_cli::nym_mode::resolve_nym_mode_with_env;
    use nym_blind_sdk::NymMixnetMode;

    #[test]
    fn cli_nym_mode_defaults_to_nym_default_and_supports_global_flag_and_env() {
        let parsed_default = Cli::try_parse_from(["nym-blind", "relay"]);
        assert!(parsed_default.is_ok());
        if let Ok(cli) = parsed_default {
            assert_eq!(
                resolve_nym_mode_with_env(cli.nym_mode, None),
                Ok(NymMixnetMode::NymDefault)
            );
            assert_eq!(
                resolve_nym_mode_with_env(cli.nym_mode, Some("nym-development")),
                Ok(NymMixnetMode::NymDevelopment)
            );
            assert!(resolve_nym_mode_with_env(cli.nym_mode, Some("bogus")).is_err());
        }

        let parsed_after =
            Cli::try_parse_from(["nym-blind", "relay", "--nym-mode", "nym-development"]);
        assert!(parsed_after.is_ok());
        if let Ok(cli) = parsed_after {
            // Explicit CLI flag overrides NYM_MIXNET_MODE env var.
            assert_eq!(
                resolve_nym_mode_with_env(cli.nym_mode, Some("nym-default")),
                Ok(NymMixnetMode::NymDevelopment)
            );
        }

        let parsed_before =
            Cli::try_parse_from(["nym-blind", "--nym-mode", "nym-default", "live-smoke"]);
        assert!(parsed_before.is_ok());
        if let Ok(cli) = parsed_before {
            assert_eq!(
                resolve_nym_mode_with_env(cli.nym_mode, Some("nym-development")),
                Ok(NymMixnetMode::NymDefault)
            );
        }
    }

    #[test]
    fn cli_recovery_flag_defaults_to_standard_and_parses_all_profiles_and_aliases() {
        use nym_blind_cli::commands::CliRecoveryProfile;
        use nym_blind_sdk::RecoveryProfile;

        let listen_default = Cli::try_parse_from(["nym-blind", "listen", "--topology", "t.json"]);
        assert!(listen_default.is_ok());
        if let Ok(Cli {
            command: Command::Listen(args),
            ..
        }) = listen_default
        {
            assert_eq!(args.recovery, CliRecoveryProfile::Standard);
            assert_eq!(
                RecoveryProfile::from(args.recovery),
                RecoveryProfile::Standard
            );
        }

        let expose_interactive = Cli::try_parse_from([
            "nym-blind",
            "expose",
            "--target",
            "127.0.0.1:22",
            "--topology",
            "t.json",
            "--recovery",
            "interactive",
        ]);
        assert!(expose_interactive.is_ok());
        if let Ok(Cli {
            command: Command::Expose(args),
            ..
        }) = expose_interactive
        {
            assert_eq!(
                RecoveryProfile::from(args.recovery),
                RecoveryProfile::Interactive
            );
        }

        let forward_cover_alias = Cli::try_parse_from([
            "nym-blind",
            "forward",
            "--peer",
            "1111111111111111111111111111111111111111111111111111111111111111",
            "--bind",
            "127.0.0.1:9090",
            "--topology",
            "t.json",
            "--profile",
            "constant-rate",
            "--recovery",
            "cover-fec",
        ]);
        assert!(forward_cover_alias.is_ok());
        if let Ok(Cli {
            command: Command::Forward(args),
            ..
        }) = forward_cover_alias
        {
            assert_eq!(
                RecoveryProfile::from(args.recovery),
                RecoveryProfile::ConstantRateCoverFec
            );
        }

        let dial_none_alias = Cli::try_parse_from([
            "nym-blind",
            "dial",
            "--peer",
            "1111111111111111111111111111111111111111111111111111111111111111",
            "--topology",
            "t.json",
            "--recovery",
            "none",
        ]);
        assert!(dial_none_alias.is_ok());
        if let Ok(Cli {
            command: Command::Dial(args),
            ..
        }) = dial_none_alias
        {
            assert_eq!(
                RecoveryProfile::from(args.recovery),
                RecoveryProfile::Standard
            );
        }
    }

    #[test]
    fn cli_unsigned_topology_flag_is_accepted_for_listen_dial_expose_and_forward() {
        let listen = Cli::try_parse_from([
            "nym-blind",
            "listen",
            "--unsigned-topology",
            "unsigned.json",
        ]);
        assert!(listen.is_ok());
        if let Ok(Cli {
            command: Command::Listen(args),
            ..
        }) = listen
        {
            assert_eq!(
                args.topology.unsigned_topology.as_deref(),
                Some(std::path::Path::new("unsigned.json"))
            );
            assert!(args.topology.topology.is_none());
        }

        let dial = Cli::try_parse_from([
            "nym-blind",
            "dial",
            "--peer",
            "1111111111111111111111111111111111111111111111111111111111111111",
            "--unsigned-topology",
            "unsigned.json",
        ]);
        assert!(dial.is_ok());

        let expose = Cli::try_parse_from([
            "nym-blind",
            "expose",
            "--target",
            "127.0.0.1:22",
            "--unsigned-topology",
            "unsigned.json",
        ]);
        assert!(expose.is_ok());

        let forward = Cli::try_parse_from([
            "nym-blind",
            "forward",
            "--peer",
            "1111111111111111111111111111111111111111111111111111111111111111",
            "--bind",
            "127.0.0.1:9090",
            "--unsigned-topology",
            "unsigned.json",
        ]);
        assert!(forward.is_ok());

        let both = Cli::try_parse_from([
            "nym-blind",
            "listen",
            "--topology",
            "signed.json",
            "--unsigned-topology",
            "unsigned.json",
        ]);
        assert!(both.is_err());
    }

    #[test]
    fn auto_topology_replaces_a_file_and_does_not_mix_with_one() {
        let peer = "11".repeat(32);
        let commands: [&[&str]; 4] = [
            &["listen"],
            &["dial", "--peer", &peer],
            &["expose", "--target", "127.0.0.1:22"],
            &["forward", "--peer", &peer, "--bind", "127.0.0.1:9090"],
        ];
        let parses = |command: &[&str], flags: &[&str]| {
            let all = [&["nym-blind"], command, flags].concat();
            Cli::try_parse_from(all).is_ok()
        };
        for command in commands {
            assert!(!parses(command, &[]), "{command:?} without relays");
            assert!(parses(command, &["--auto-topology"]));
            assert!(parses(
                command,
                &[
                    "--auto-topology",
                    "--epoch-blocks",
                    "60",
                    "--min-stake",
                    "5"
                ]
            ));
            for flags in [
                ["--topology", "t.json"],
                ["--unsigned-topology", "t.json"],
                ["--grace-unsigned-topology", "t.json"],
                ["--trust-authority", &peer],
            ] {
                let both = [&["--auto-topology"], &flags[..]].concat();
                assert!(!parses(command, &both), "{command:?} {flags:?}");
            }
        }
    }

    #[test]
    fn cli_discover_topology_and_announce_line_flags_parse() {
        let discover = Cli::try_parse_from([
            "nym-blind",
            "discover-topology",
            "--out",
            "unsigned.json",
            "--out-grace",
            "grace.json",
        ]);
        assert!(discover.is_ok());
        if let Ok(Cli {
            command: Command::DiscoverTopology(args),
            ..
        }) = discover
        {
            assert_eq!(
                args.out.as_deref(),
                Some(std::path::Path::new("unsigned.json"))
            );
            assert_eq!(
                args.out_grace.as_deref(),
                Some(std::path::Path::new("grace.json"))
            );
        }

        let alias = Cli::try_parse_from(["nym-blind", "discover"]);
        assert!(alias.is_ok());

        let announce = Cli::try_parse_from([
            "nym-blind",
            "announce-line",
            "--nym-address",
            "id.enc@gw",
            "--from-epoch",
            "274",
        ]);
        assert!(announce.is_ok());
    }
}
