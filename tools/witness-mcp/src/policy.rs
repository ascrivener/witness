//! What the operator lets the agent spend. An operation's cost is what it takes from the account,
//! read off the effects the service's own rules say it has.

use crate::{
	config::{Limit, Policy, asset_name},
	error::{Result, error},
};
use std::collections::BTreeMap;
use witness_types::{AccountId, Amount, Asset, StorageKey};

/// What an operation takes from the account, for each asset it takes any of.
pub type Cost = BTreeMap<Asset, Amount>;

/// What `effects` take from `account`, whose balances were as `balance` says. An error if they do
/// anything no tool should: move assets out of witness, or change its code.
pub fn cost(
	effects: &witness_rules::Effects,
	account: &AccountId,
	mut balance: impl FnMut(Asset) -> Result<Amount>,
) -> Result<Cost> {
	if !effects.transfers.is_empty() || effects.solicit.is_some() || effects.upgrade.is_some() {
		return error("internal", "the operation would do more than its tool may");
	}
	let mut cost = Cost::new();
	for (key, value) in &effects.writes {
		let Ok(StorageKey::Balance(owner, asset)) = codec::DecodeAll::decode_all(&mut &key[..]) else { continue };
		if owner != *account {
			continue;
		}
		let after: Amount = match value {
			None => 0,
			Some(v) => codec::DecodeAll::decode_all(&mut &v[..])
				.or_else(|_| error("internal", "the operation would write a balance that isn't one"))?,
		};
		let before = balance(asset)?;
		if after < before {
			cost.insert(asset, before - after);
		}
	}
	Ok(cost)
}

/// The balances `effects` leave `account` with, of the assets they touch.
pub fn balances_after(effects: &witness_rules::Effects, account: &AccountId) -> Cost {
	let balance = |(key, value): (&Vec<u8>, &Option<Vec<u8>>)| match codec::DecodeAll::decode_all(&mut &key[..]) {
		Ok(StorageKey::Balance(owner, asset)) if owner == *account => {
			Some((asset, value.as_ref().map_or(Some(0), |v| codec::DecodeAll::decode_all(&mut &v[..]).ok())?))
		},
		_ => None,
	};
	effects.writes.iter().filter_map(balance).collect()
}

/// Whether `policy` lets `tool` be used at all.
pub fn check_tool(policy: &Policy, tool: &str) -> Result<()> {
	if policy.allow.contains(tool) {
		return Ok(());
	}
	error("not_allowed", format!("the operator's policy doesn't allow {tool}"))
}

/// Whether an operation costing `cost` may go ahead, `spent` being what others count for: `true` if
/// only with the operator's approval.
pub fn check_cost(policy: &Policy, cost: &Cost, spent: impl Fn(Asset) -> Amount) -> Result<bool> {
	let mut approve = false;
	for (&asset, &amount) in cost {
		let name = asset_name(&asset);
		let Some(limit) = policy.limits.get(&asset) else {
			return error("no_limit_set", format!("the operator's policy sets no limit for asset {name}, so none can be spent"));
		};
		if amount > limit.per_op {
			return error("over_per_op", format!("this costs {amount} of {name}, and an operation may cost at most {}", limit.per_op));
		}
		let left = left(limit, spent(asset));
		if amount > left {
			return error(
				"over_per_day",
				format!("this costs {amount} of {name}, and {left} is left of the {} allowed in 24 hours", limit.per_day),
			);
		}
		approve |= amount > limit.approve_above;
	}
	Ok(approve)
}

/// What's left of a limit's 24 hours.
pub fn left(limit: &Limit, spent: Amount) -> Amount {
	limit.per_day.saturating_sub(spent)
}

#[cfg(test)]
mod tests {
	use super::*;
	use codec::Encode;
	use witness_types::TEST_ASSET;

	const OTHER: Asset = Asset { service: 9, id: 1 };
	const ME: AccountId = [1; 32];

	fn policy() -> Policy {
		Policy {
			allow: ["commit_witness".to_string()].into(),
			limits: [(TEST_ASSET, Limit { per_op: 500, per_day: 1000, approve_above: 200 })].into(),
		}
	}

	fn code(cost: &[(Asset, Amount)], spent: Amount) -> std::result::Result<bool, &'static str> {
		check_cost(&policy(), &cost.iter().copied().collect(), |_| spent).map_err(|e| e.code)
	}

	#[test]
	fn limits_are_inclusive() {
		assert_eq!(code(&[(TEST_ASSET, 200)], 0), Ok(false));
		assert_eq!(code(&[(TEST_ASSET, 201)], 0), Ok(true));
		assert_eq!(code(&[(TEST_ASSET, 500)], 500), Ok(true));
		assert_eq!(code(&[(TEST_ASSET, 501)], 0), Err("over_per_op"));
		assert_eq!(code(&[(TEST_ASSET, 500)], 501), Err("over_per_day"));
		assert_eq!(code(&[(TEST_ASSET, 1)], Amount::MAX), Err("over_per_day"));
	}

	#[test]
	fn an_asset_without_a_limit_cannot_be_spent() {
		assert_eq!(code(&[(TEST_ASSET, 1), (OTHER, 1)], 0), Err("no_limit_set"));
		assert_eq!(code(&[], 0), Ok(false), "costing nothing needs no limit");
	}

	#[test]
	fn only_allowed_tools() {
		assert!(check_tool(&policy(), "commit_witness").is_ok());
		assert_eq!(check_tool(&policy(), "create_bounty").unwrap_err().code, "not_allowed");
	}

	#[test]
	fn cost_is_what_leaves_the_account() {
		let write = |who: AccountId, asset, amount: Option<Amount>| (StorageKey::Balance(who, asset).encode(), amount.map(|a| a.encode()));
		let mut fx = witness_rules::Effects {
			writes: [write(ME, TEST_ASSET, Some(70)), write(ME, OTHER, None), write([2; 32], TEST_ASSET, None)].into(),
			..Default::default()
		};
		let before = |asset| Ok(if asset == TEST_ASSET { 100 } else { 5 });
		assert_eq!(cost(&fx, &ME, before).unwrap(), [(TEST_ASSET, 30), (OTHER, 5)].into());
		assert_eq!(cost(&fx, &ME, |_| Ok(0)).unwrap(), Cost::new(), "a credit costs nothing");
		fx.transfers.push((1, [0; 128]));
		assert!(cost(&fx, &ME, before).is_err());
	}
}
