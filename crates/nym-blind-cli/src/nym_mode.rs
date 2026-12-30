use clap::ValueEnum;
use nym_blind_sdk::NymMixnetMode;

/// CLI value enum for `--nym-mode <nym-default|nym-development>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliNymMode {
    /// Production default: 100% stock `nym-sdk 4.0.0` traffic & Poisson cover defaults.
    #[value(name = "nym-default")]
    NymDefault,
    /// Local dev/testing: disables client-side main Poisson burst pacing for faster multi-process testing.
    #[value(name = "nym-development")]
    NymDevelopment,
}

impl From<CliNymMode> for NymMixnetMode {
    fn from(value: CliNymMode) -> Self {
        match value {
            CliNymMode::NymDefault => Self::NymDefault,
            CliNymMode::NymDevelopment => Self::NymDevelopment,
        }
    }
}

pub fn resolve_nym_mode_with_env(
    cli_flag: Option<CliNymMode>,
    env_val: Option<&str>,
) -> Result<NymMixnetMode, String> {
    if let Some(mode) = cli_flag {
        return Ok(mode.into());
    }
    if let Some(raw) = env_val.map(str::trim).filter(|s| !s.is_empty()) {
        return raw
            .parse::<NymMixnetMode>()
            .map_err(|e| format!("invalid NYM_MIXNET_MODE='{raw}': {e}"));
    }
    Ok(NymMixnetMode::NymDefault)
}

#[allow(dead_code)]
pub fn resolve_nym_mode(cli_flag: Option<CliNymMode>) -> Result<NymMixnetMode, String> {
    let env_val = std::env::var("NYM_MIXNET_MODE").ok();
    resolve_nym_mode_with_env(cli_flag, env_val.as_deref())
}
