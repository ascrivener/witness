//! The operator's configuration: a JSON file, with paths relative to it. Unknown fields are errors,
//! so a misspelt limit can't pass for none.

use serde::{Deserialize, Deserializer, de::Error as _};
use std::{
	collections::{BTreeMap, BTreeSet},
	path::{Path, PathBuf},
};
use witness_types::{Amount, Asset, Gas, Hash, MAX_CHECK_GAS, TEST_ASSET};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
	Sim,
	Testnet,
	Live,
}

impl Mode {
	pub fn name(self) -> &'static str {
		match self {
			Mode::Sim => "sim",
			Mode::Testnet => "testnet",
			Mode::Live => "live",
		}
	}
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
	pub mode: Mode,
	/// `live` needs it to be true: the assets are worth something.
	#[serde(default)]
	pub real_value: bool,
	/// The simulated chain, for `sim`.
	pub sim_dir: Option<PathBuf>,
	/// The node, for `testnet` and `live`.
	pub node: Option<NodeConfig>,
	/// The witness service's id.
	pub service: u32,
	/// The account's key. `serve --read-only` needs none.
	pub key_file: Option<PathBuf>,
	pub state_dir: PathBuf,
	/// The one directory tools read files from.
	pub workspace: PathBuf,
	/// Where artifacts are shared with others.
	pub exchange: Option<PathBuf>,
	pub approvals_dir: PathBuf,
	#[serde(default)]
	pub checks: Vec<CheckConfig>,
	/// Nothing may be done or spent without one.
	#[serde(default)]
	pub policy: Policy,
	#[serde(default)]
	pub check_limits: CheckLimits,
}

/// Where the chain is, and which it must be.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
	/// The node's JSON-RPC URL.
	pub rpc: String,
	/// The genesis hash the node's chain must have.
	#[serde(deserialize_with = "hash")]
	pub genesis: Hash,
	/// The code hash the witness service must have.
	#[serde(deserialize_with = "hash")]
	pub code_hash: Hash,
	/// The repository's `scripts` directory.
	pub scripts: PathBuf,
}

/// A check the operator knows: its blob, and what it says of itself.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckConfig {
	pub name: String,
	pub file: PathBuf,
	#[serde(default)]
	pub about: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
	/// The state-changing tools the agent may use.
	#[serde(default)]
	pub allow: BTreeSet<String>,
	/// What may be spent of each asset. One without an entry can't be spent.
	#[serde(default, deserialize_with = "limits")]
	pub limits: BTreeMap<Asset, Limit>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limit {
	/// The most one operation may cost.
	#[serde(deserialize_with = "amount")]
	pub per_op: Amount,
	/// The most all operations of the last 24 hours may cost together.
	#[serde(deserialize_with = "amount")]
	pub per_day: Amount,
	/// An operation costing more than this waits for the operator's approval.
	#[serde(deserialize_with = "amount")]
	pub approve_above: Amount,
}

/// What a check may use when it's run here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CheckLimits {
	pub gas: Gas,
	pub seconds: u64,
	pub memory_mb: u64,
}

impl Default for CheckLimits {
	fn default() -> Self {
		CheckLimits { gas: MAX_CHECK_GAS, seconds: 60, memory_mb: 1024 }
	}
}

fn hash<'de, D: Deserializer<'de>>(d: D) -> Result<Hash, D::Error> {
	let s = String::deserialize(d)?;
	parse_hash(&s).ok_or_else(|| D::Error::custom("not a hash: 64 hex digits"))
}

fn amount<'de, D: Deserializer<'de>>(d: D) -> Result<Amount, D::Error> {
	let s = String::deserialize(d)?;
	parse_amount(&s).ok_or_else(|| D::Error::custom("not an amount: a string of decimal digits"))
}

fn limits<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<Asset, Limit>, D::Error> {
	/// The entries as written, so an asset named twice is seen.
	struct Entries;
	impl<'de> serde::de::Visitor<'de> for Entries {
		type Value = BTreeMap<Asset, Limit>;
		fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
			f.write_str("an object of limits by asset")
		}
		fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
			let mut out = BTreeMap::new();
			while let Some((name, limit)) = map.next_entry::<String, Limit>()? {
				let asset = parse_asset(&name)
					.ok_or_else(|| A::Error::custom(format!("{name} is not an asset: SERVICE:ID, or test")))?;
				if out.insert(asset, limit).is_some() {
					return Err(A::Error::custom(format!("two limits for asset {name}")));
				}
			}
			Ok(out)
		}
	}
	d.deserialize_map(Entries)
}

/// Decimal digits, and nothing else (`parse` alone would take a `+`).
pub fn parse_amount(s: &str) -> Option<Amount> {
	s.bytes().all(|b| b.is_ascii_digit()).then(|| s.parse().ok()).flatten()
}

pub fn parse_asset(s: &str) -> Option<Asset> {
	if s == "test" {
		return Some(TEST_ASSET);
	}
	let (service, id) = s.split_once(':')?;
	let id_of = |s: &str| u32::try_from(parse_amount(s)?).ok();
	Some(Asset { service: id_of(service)?, id: id_of(id)? })
}

pub fn asset_name(asset: &Asset) -> String {
	if *asset == TEST_ASSET { "test".into() } else { format!("{}:{}", asset.service, asset.id) }
}

pub fn parse_hex(s: &str) -> Option<Vec<u8>> {
	let s = s.strip_prefix("0x").unwrap_or(s);
	if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
		return None;
	}
	(0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

pub fn parse_hash(s: &str) -> Option<Hash> {
	// The length first: what's decoded may be the agent's.
	if s.len() > 66 { None } else { parse_hex(s)?.try_into().ok() }
}

impl Config {
	/// Read and check the configuration at `path`.
	pub fn load(path: &Path) -> Result<Config, String> {
		let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
		let dir = path.parent().unwrap_or(Path::new(""));
		Config::parse(&text, dir).map_err(|e| format!("{}: {e}", path.display()))
	}

	/// Parse `text`, with its relative paths taken from `dir`.
	pub fn parse(text: &str, dir: &Path) -> Result<Config, String> {
		let mut config: Config = serde_json::from_str(text).map_err(|e| e.to_string())?;
		let resolve = |path: &mut PathBuf| *path = dir.join(&*path);
		let Config { sim_dir, node, key_file, state_dir, workspace, exchange, approvals_dir, checks, .. } = &mut config;
		for path in [state_dir, workspace, approvals_dir] {
			resolve(path);
		}
		for path in [sim_dir, key_file, exchange].into_iter().flatten() {
			resolve(path);
		}
		if let Some(node) = node {
			resolve(&mut node.scripts);
		}
		for check in checks {
			resolve(&mut check.file);
		}
		config.check()?;
		Ok(config)
	}

	fn check(&self) -> Result<(), String> {
		let mode = self.mode.name();
		match self.mode {
			Mode::Sim if self.sim_dir.is_none() => return Err("sim needs sim_dir".into()),
			Mode::Sim if self.node.is_some() => return Err("sim takes no node".into()),
			Mode::Testnet | Mode::Live if self.node.is_none() => return Err(format!("{mode} needs node")),
			Mode::Testnet | Mode::Live if self.sim_dir.is_some() => return Err(format!("{mode} takes no sim_dir")),
			_ => {},
		}
		// Said twice on purpose: nobody should reach real money by changing one word.
		if (self.mode == Mode::Live) != self.real_value {
			return Err("live needs \"real_value\": true, and no other mode takes it".into());
		}
		if self.check_limits.gas > MAX_CHECK_GAS {
			return Err(format!("check_limits.gas is more than a check may ever use, {MAX_CHECK_GAS}"));
		}
		if self.check_limits.seconds == 0 || self.check_limits.memory_mb == 0 {
			return Err("check_limits must leave a check some time and memory".into());
		}
		let mut names = BTreeSet::new();
		if let Some(twice) = self.checks.iter().find(|c| !names.insert(&c.name)) {
			return Err(format!("two checks named {}", twice.name));
		}
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	const SIM: &str = r#"{
		"mode": "sim", "sim_dir": "sim", "service": 1, "key_file": "key", "state_dir": "state",
		"workspace": "workspace", "exchange": "../exchange", "approvals_dir": "/approvals",
		"checks": [{ "name": "factor", "file": "../out/factor-check.jam" }],
		"policy": {
			"allow": ["create_bounty"],
			"limits": { "test": { "per_op": "500", "per_day": "1000", "approve_above": "200" } }
		}
	}"#;

	fn parse(text: &str) -> Result<Config, String> {
		Config::parse(text, Path::new("/base"))
	}

	fn error(from: &str, to: &str) -> String {
		assert!(SIM.contains(from));
		parse(&SIM.replace(from, to)).unwrap_err()
	}

	#[test]
	fn reads_the_designs_example() {
		let c = parse(SIM).unwrap();
		assert_eq!(c.sim_dir.as_deref(), Some(Path::new("/base/sim")));
		assert_eq!(c.approvals_dir, Path::new("/approvals"));
		assert_eq!(c.checks[0].file, Path::new("/base/../out/factor-check.jam"));
		assert_eq!(c.policy.limits[&TEST_ASSET], Limit { per_op: 500, per_day: 1000, approve_above: 200 });
		assert_eq!(c.check_limits, CheckLimits { gas: 5_000_000_000, seconds: 60, memory_mb: 1024 });
	}

	#[test]
	fn a_node_replaces_sim_dir() {
		let node = format!(
			r#""node": {{ "rpc": "ws://localhost:19800", "genesis": "0x{0}", "code_hash": "{0}", "scripts": "../scripts" }}"#,
			"ab".repeat(32)
		);
		let testnet = SIM.replace(r#""mode": "sim", "sim_dir": "sim""#, &format!(r#""mode": "testnet", {node}"#));
		let c = parse(&testnet).unwrap();
		let n = c.node.unwrap();
		assert_eq!((n.genesis, n.code_hash), ([0xab; 32], [0xab; 32]));
		assert_eq!(n.scripts, Path::new("/base/../scripts"));

		let live = testnet.replace(r#""testnet""#, r#""live""#);
		assert!(parse(&live).unwrap_err().contains("real_value"));
		assert!(parse(&live.replace(r#""live""#, r#""live", "real_value": true"#)).is_ok());
		assert!(parse(&testnet.replace(r#""testnet""#, r#""testnet", "real_value": true"#)).is_err());
		assert!(parse(&testnet.replace(&"ab".repeat(32), "ab")).unwrap_err().contains("not a hash"));
	}

	#[test]
	fn refuses_what_it_does_not_understand() {
		assert!(error("per_day", "per_dya").contains("unknown field"));
		assert!(error(r#""service""#, r#""srevice""#).contains("unknown field"));
		assert!(error(r#""500""#, "500").contains("expected a string"));
		assert!(error(r#""500""#, r#""-500""#).contains("not an amount"));
		assert!(error(r#""500""#, r#""""#).contains("not an amount"));
		assert!(error(r#""test":"#, r#""tset":"#).contains("not an asset"));
		assert!(error(r#""mode": "sim""#, r#""mode": "testnet""#).contains("needs node"));
		assert!(error(r#""sim_dir": "sim","#, "").contains("needs sim_dir"));
	}

	#[test]
	fn one_limit_an_asset_however_it_is_named() {
		let limit = r#"{ "per_op": "1", "per_day": "1", "approve_above": "1" }"#;
		let twice = format!(r#""limits": {{ "4294967295:0": {limit}, "#);
		assert!(error(r#""limits": {"#, &twice).contains("two limits"));
	}

	#[test]
	fn no_policy_allows_nothing() {
		let mut v: serde_json::Value = serde_json::from_str(SIM).unwrap();
		v.as_object_mut().unwrap().remove("policy");
		let c = parse(&v.to_string()).unwrap();
		assert!(c.policy.allow.is_empty() && c.policy.limits.is_empty());
	}
}
