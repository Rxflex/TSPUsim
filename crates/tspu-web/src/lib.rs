//! The `TSPUsim` model in the browser: the playground calls these functions
//! with a profile and a capture or a crafted exchange, and gets the
//! timeline back as JSON. Nothing leaves the page.

mod profiles;
mod run;

use run::Input;
use serde_json::json;
use std::time::Duration;
use tspu_core::capture;
use tspu_core::clock::StartTime;
use tspu_core::craft::{self, Exchange};
use wasm_bindgen::prelude::wasm_bindgen;

/// The shipped profiles as JSON: `[{path, name, description, text}]`.
#[wasm_bindgen]
pub fn profiles() -> String {
    let list: Vec<_> = profiles::SHIPPED
        .iter()
        .map(|(path, text)| {
            let info = profiles::load(path, text).map(|p| p.info).ok();
            json!({
                "path": path,
                "name": info.as_ref().map_or_else(|| (*path).to_owned(), |i| i.name.clone()),
                "description": info.map(|i| i.description).unwrap_or_default(),
                "text": text,
            })
        })
        .collect();
    serde_json::Value::from(list).to_string()
}

/// Replays a pcap or pcapng capture. `clock` is empty or a start time such
/// as `sat 23:58`.
///
/// # Errors
/// A message if the profile, the capture or the clock is invalid.
#[wasm_bindgen]
pub fn analyze(
    profile_path: &str,
    profile_text: &str,
    capture_bytes: &[u8],
    clock: &str,
) -> Result<String, String> {
    let policy = profiles::load(profile_path, profile_text).map_err(|e| e.to_string())?;
    let frames = capture::read_frames(capture_bytes).map_err(|e| e.to_string())?;
    let start = frames.first().map(|f| f.at).unwrap_or_default();
    let mut skipped = 0;
    let inputs: Vec<Input> = frames
        .iter()
        .filter_map(|f| {
            let ip = f.ip();
            skipped += usize::from(ip.is_none());
            Some(Input { at: f.at.saturating_sub(start), raw: ip?.to_vec(), note: None })
        })
        .collect();
    let mut report = run::run(policy, inputs, start, parse_clock(clock)?);
    report.skipped = skipped;
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

/// Builds an exchange from JSON (see `tspu_core::craft::Exchange`) and
/// runs it. Without `clock` the run starts at `now_unix` seconds.
///
/// # Errors
/// A message if the profile, the exchange or the clock is invalid.
#[wasm_bindgen]
pub fn craft(
    profile_path: &str,
    profile_text: &str,
    exchange: &str,
    clock: &str,
    now_unix: f64,
) -> Result<String, String> {
    let policy = profiles::load(profile_path, profile_text).map_err(|e| e.to_string())?;
    let x: Exchange = serde_json::from_str(exchange).map_err(|e| format!("exchange: {e}"))?;
    let inputs =
        craft::build(&x).into_iter().map(|c| Input { at: c.at, raw: c.raw, note: Some(c.note) }).collect();
    let start = Duration::try_from_secs_f64(now_unix).unwrap_or_default();
    let report = run::run(policy, inputs, start, parse_clock(clock)?);
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

fn parse_clock(clock: &str) -> Result<Option<StartTime>, String> {
    if clock.trim().is_empty() { Ok(None) } else { clock.parse().map(Some) }
}
