//! Questions to the Nym contracts on the Nyx chain, always at one fixed block.
//!
//! An answer about a past block never changes, so everybody who asks gets the same one.
//! Field names confirmed on mainnet on 2027-01-01:
//! - mixnet contract, `get_nym_node_details` → `details.bond_information` (`owner`,
//!   `is_unbonding`, `node.identity_key`) and `details.rewarding_details` (`operator`,
//!   `delegates`, decimal strings in unym)
//! - performance contract, `last_submitted_measurement` → `data.epoch_id` and
//!   `node_performance_paged` → `performance[].epoch_id`, `performance[].score`

use base64::Engine as _;
use serde_json::{json, Value};

use relay::epoch::{join_url, unwrap_rpc_result, DiscoveryHttp};

use super::schema::AbciQueryResult;
use super::{DiscoveryConfig, DiscoveryError};

/// Nym epochs, one hour each, whose scores are averaged.
pub const SCORE_EPOCHS: u64 = 24;

const UNYM_PER_NYM: u128 = 1_000_000;
/// Scores are compared as whole millionths, so that every machine rounds the same way.
const SCORE_DECIMALS: usize = 6;

/// What the chain says about one bonded Nym node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainNode {
    /// Wallet that bonded the node.
    pub owner: String,
    /// Base58 Ed25519 identity of the node.
    pub identity_key: String,
    /// Pledge plus delegations, in whole NYM.
    pub stake_nym: u128,
}

/// Build the URL that asks `contract` a question at block `height`.
pub fn contract_query_url(base: &str, contract: &str, question: &Value, height: u64) -> String {
    let question = question.to_string();
    let mut request = Vec::with_capacity(contract.len() + question.len() + 8);
    for (tag, bytes) in [(0x0A, contract.as_bytes()), (0x12, question.as_bytes())] {
        request.push(tag);
        push_varint(&mut request, bytes.len() as u64);
        request.extend_from_slice(bytes);
    }
    format!(
        "{}?path=%22%2Fcosmwasm.wasm.v1.Query%2FSmartContractState%22&data=0x{}&height={height}&prove=false",
        join_url(base, "abci_query"),
        hex::encode(request)
    )
}

/// Ask every configured RPC server. Those that answer must agree.
async fn ask(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
    contract: &str,
    question: &Value,
    height: u64,
) -> Result<Value, DiscoveryError> {
    let mut agreed: Option<Value> = None;
    let mut last_err = DiscoveryError::Rpc("no Nyx RPC URLs succeeded for a contract".to_string());
    for base in config.nyx_rpc_urls.iter().filter(|u| !u.trim().is_empty()) {
        let url = contract_query_url(base, contract, question, height);
        let answer = http.get_text(&url).await.map_err(DiscoveryError::from);
        match answer.and_then(|body| parse_answer(&body)) {
            Ok(answer) => match agreed {
                Some(ref first) if *first != answer => {
                    return Err(DiscoveryError::Rpc(format!(
                        "Nyx RPC URLs disagree about {question} at height {height}"
                    )));
                }
                _ => agreed = Some(answer),
            },
            Err(err) => last_err = err,
        }
    }
    agreed.ok_or(last_err)
}

/// The node as it was at `height`, or `None` if it was not bonded.
pub async fn node_at(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
    node_id: u32,
    height: u64,
) -> Result<Option<ChainNode>, DiscoveryError> {
    let question = json!({ "get_nym_node_details": { "node_id": node_id } });
    let answer = ask(config, http, &config.mixnet_contract, &question, height).await?;
    let details = &answer["details"];
    if details.is_null() || details["bond_information"]["is_unbonding"] == Value::Bool(true) {
        return Ok(None);
    }
    let text = |value: &Value| value.as_str().map(str::to_string);
    let bond = &details["bond_information"];
    let rewarding = &details["rewarding_details"];
    let node = (|| {
        let stake = parse_fixed(rewarding["operator"].as_str()?, 0)?
            .checked_add(parse_fixed(rewarding["delegates"].as_str()?, 0)?)?;
        Some(ChainNode {
            owner: text(&bond["owner"])?,
            identity_key: text(&bond["node"]["identity_key"])?,
            stake_nym: stake / UNYM_PER_NYM,
        })
    })();
    node.map(Some).ok_or_else(|| {
        DiscoveryError::Rpc(format!("unexpected contract answer about node {node_id}"))
    })
}

/// The Nym epoch whose scores were being written at `height`. Earlier ones are complete.
pub async fn scoring_epoch_at(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
    height: u64,
) -> Result<u64, DiscoveryError> {
    let question = json!({ "last_submitted_measurement": {} });
    let answer = ask(
        config,
        http,
        &config.performance_contract,
        &question,
        height,
    )
    .await?;
    answer["data"]["epoch_id"]
        .as_u64()
        .filter(|epoch| *epoch > SCORE_EPOCHS)
        .ok_or_else(|| DiscoveryError::Rpc(format!("no node scores at height {height}")))
}

/// Mean score over the [`SCORE_EPOCHS`] complete Nym epochs before `scoring_epoch`, in
/// millionths. An hour without a score counts as zero.
pub async fn score_at(
    config: &DiscoveryConfig,
    http: &dyn DiscoveryHttp,
    node_id: u32,
    scoring_epoch: u64,
    height: u64,
) -> Result<u128, DiscoveryError> {
    let first = scoring_epoch - SCORE_EPOCHS;
    let question = json!({ "node_performance_paged": {
        "node_id": node_id, "start_after": first - 1, "limit": SCORE_EPOCHS } });
    let answer = ask(
        config,
        http,
        &config.performance_contract,
        &question,
        height,
    )
    .await?;
    let rows = answer["performance"].as_array().ok_or_else(|| {
        DiscoveryError::Rpc(format!("unexpected score answer about node {node_id}"))
    })?;
    let sum: u128 = rows
        .iter()
        .filter(|row| {
            row["epoch_id"]
                .as_u64()
                .is_some_and(|epoch| (first..scoring_epoch).contains(&epoch))
        })
        .filter_map(|row| parse_fixed(row["score"].as_str()?, SCORE_DECIMALS))
        .sum();
    Ok(sum / u128::from(SCORE_EPOCHS))
}

/// Parse an unsigned decimal string, keeping `decimals` digits and cutting off the rest.
pub(super) fn parse_fixed(text: &str, decimals: usize) -> Option<u128> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let digits = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() || !digits(whole) || !digits(fraction) {
        return None;
    }
    let kept: String = fraction
        .chars()
        .chain(std::iter::repeat('0'))
        .take(decimals)
        .collect();
    format!("{whole}{kept}").parse().ok()
}

fn parse_answer(body: &str) -> Result<Value, DiscoveryError> {
    let bad = |what: String| DiscoveryError::Rpc(format!("contract query failed: {what}"));
    let response = serde_json::from_value::<AbciQueryResult>(unwrap_rpc_result(body)?)
        .map_err(|e| bad(e.to_string()))?
        .response;
    if response.code != 0 {
        return Err(bad(response.log));
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(response.value.unwrap_or_default())
        .map_err(|e| bad(e.to_string()))?;
    // `QuerySmartContractStateResponse { bytes data = 1 }`
    let data = raw
        .split_first()
        .filter(|(tag, _)| **tag == 0x0A)
        .and_then(|(_, rest)| {
            let (len, rest) = read_varint(rest)?;
            rest.get(..usize::try_from(len).ok()?)
        })
        .ok_or_else(|| bad("empty or malformed answer".to_string()))?;
    serde_json::from_slice(data).map_err(|e| bad(e.to_string()))
}

fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value & 0x7F) as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn read_varint(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let mut value = 0u64;
    for (i, byte) in bytes.iter().enumerate().take(9) {
        value |= u64::from(byte & 0x7F) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((value, &bytes[i + 1..]));
        }
    }
    None
}
