//! What a state-changing tool goes through: built, tried on the service's own rules, held to the
//! policy, put on disk, signed, submitted, and followed until its fate is known.

use crate::{
	approvals::Approvals,
	artifacts::Artifacts,
	chain::{Chain, ChainError, Submitted},
	config::Config,
	error::{Result, ToolError, error, retryable},
	files::{Workspace, hex, random},
	journal::{Action, Bytes, Hex, Journal, Operation, Signed, State, Trust, crash_point, now},
	market::Phase,
	policy::{self, Cost},
	rules::{self, View},
	worker::{Ran, Runner},
};
use codec::{DecodeAll, Encode};
use ed25519_dalek::SigningKey;
use serde_json::Value;
use std::{cell::RefCell, collections::BTreeMap};
use witness_cli::{Attest, Blob, Built, Cited, Reveal};
use witness_types::{
	AccountId, Attestation, AttestationId, BlobRef, BountyId, BountyStatus, BountyTerms, CommitRecord, Gas, Hash, StorageKey,
	Verified,
};

/// Claims loaded for one op, each counted as often as it's cited: a bounty can name thousands of
/// entries of big ones.
const MAX_CITED: usize = 256 << 20;
/// How long an op handed to the chain is given to show before it's sent again unasked.
const RESEND: u64 = 60;

/// Everything but the chain and the journal, which change.
pub struct Context {
	pub config: Config,
	pub runner: Box<dyn Runner>,
	/// `None` if the server is read-only.
	pub key: Option<SigningKey>,
	pub account: Option<AccountId>,
	pub artifacts: Artifacts,
	pub approvals: Approvals,
	pub workspace: Workspace,
}

pub struct Server {
	pub cx: Context,
	pub chain: Box<dyn Chain>,
	pub journal: Journal,
	/// Whether what an earlier run left unfinished has been looked at.
	pub recovered: bool,
}

/// Something to do, before it's known whether it may be done.
pub struct Plan {
	pub tool: &'static str,
	pub action: Action,
	/// What it is, for the agent and the operator. No secret is in it.
	pub terms: serde_json::Map<String, Value>,
	/// Artifacts needed later, to be copied to the server's own store: the exchange may lose them.
	pub keep: Vec<Hash>,
	pub keep_claims: Vec<AttestationId>,
	/// The gas a check used in planning it.
	pub gas: Option<Gas>,
	pub warnings: Vec<String>,
}

/// What an op would do now.
pub struct Preflight {
	built: Built,
	verified: Verified,
	nonce: Option<u64>,
	pub cost: Cost,
	pub gas: Option<Gas>,
	pub effects: witness_rules::Effects,
	pub warning: Option<String>,
}

/// For a check that said yes when its witness was committed to. Failing to run it again, on a machine
/// that's busier or with lower limits, is no reason to lose the reward and the deposit.
struct SaidYes<'a> {
	runner: &'a dyn Runner,
	failed: RefCell<Option<ToolError>>,
}

impl Runner for SaidYes<'_> {
	fn run(&self, blob: &[u8], args: &[u8], gas: Gas) -> Result<Ran> {
		self.runner.run(blob, args, gas).or_else(|e| {
			*self.failed.borrow_mut() = Some(e);
			Ok((Ok(()), 0))
		})
	}
}

/// What the chain says of an op that was signed.
enum Fate {
	Landed { bounty: Option<BountyId>, note: Option<&'static str> },
	/// It hasn't landed, and could.
	Open,
	Never(String),
}

/// The rules' reasons that only become truer with time.
const FOR_GOOD: [&str; 6] = [
	"bounty not accepting commitments",
	"expiry too soon",
	"reveal window closed",
	"bounty not open",
	"committed after expiry",
	"already attested",
];

/// An op the rules refuse, for `reason`.
fn refused<T>(reason: &str) -> Result<T> {
	match reason {
		"insufficient balance" => error("insufficient_balance", "the account doesn't have what this would take: see get_status"),
		"no such bounty" => error("no_such_bounty", reason),
		"bounty not accepting commitments" => error("bounty_not_open", "the bounty takes no more commitments"),
		"claim window still open" | "reveal window still open" | "commitment too recent" | "disclosure window still open" =>
			retryable("too_early", format!("{reason}: get_bounty says when it's time")),
		_ => error("refused", format!("the service would refuse this: {reason}")),
	}
}

impl Context {
	pub fn service(&self) -> u32 {
		self.config.service
	}

	pub fn me(&self) -> Result<AccountId> {
		self.account.map_or_else(|| error("no_account", "the server has no account"), Ok)
	}

	fn key(&self) -> Result<&SigningKey> {
		self.key.as_ref().map_or_else(|| error("read_only", "the server is read-only"), Ok)
	}

	fn cited(&self, budget: &mut usize, loaded: &mut BTreeMap<AttestationId, Cited>, id: &AttestationId) -> Result<Cited> {
		if !loaded.contains_key(id) {
			loaded.insert(*id, self.artifacts.need_claim(id)?);
		}
		let cited = &loaded[id];
		let len: usize = cited.1.iter().map(|s| s.len() + 32).sum();
		*budget = budget.checked_sub(len).map_or_else(|| error("too_large", "this cites more attested data than the server will load"), Ok)?;
		Ok(cited.clone())
	}

	fn load_trust(&self, budget: &mut usize, loaded: &mut BTreeMap<AttestationId, Cited>, trust: &[Trust]) -> Result<Vec<(Cited, u32)>> {
		trust.iter().map(|t| Ok((self.cited(budget, loaded, &t.attestation.0)?, t.entry))).collect()
	}

	/// The reveal of `witness` for bounty `bounty_id`, with artifacts from wherever they are.
	pub fn reveal(
		&self,
		bounty_id: BountyId,
		terms: &BountyTerms,
		trust: &[Trust],
		hunter: AccountId,
		salt: Hash,
		witness: Vec<u8>,
	) -> Result<Built> {
		let (mut budget, mut loaded) = (MAX_CITED, BTreeMap::new());
		let blobs = terms
			.blobs
			.iter()
			.map(|blob| match blob {
				BlobRef::Blob(b) => Ok(Blob::Plain(self.artifacts.need(&b.hash, "the bounty's blob")?)),
				BlobRef::Attested { attestation, entry } => Ok(Blob::Attested(self.cited(&mut budget, &mut loaded, attestation)?, *entry)),
			})
			.collect::<Result<_>>()?;
		let reveal = Reveal {
			bounty_id,
			check: self.artifacts.need(&terms.check_hash, "the bounty's check")?,
			params: terms.params.clone(),
			blobs,
			trust: self.load_trust(&mut budget, &mut loaded, trust)?,
			check_gas: terms.check_gas,
			hunter,
			salt,
			witness,
		};
		witness_cli::reveal(reveal).or_else(|e| error("invalid_input", e))
	}

	/// An attestation, and what citing it takes.
	pub fn attest(&self, nonce: u64, check: &Hash, attest: Attest, trust: &[Trust]) -> Result<(Built, Cited)> {
		let trust = self.load_trust(&mut { MAX_CITED }, &mut BTreeMap::new(), trust)?;
		let attest = Attest { check: self.artifacts.need(check, "the check")?, trust, ..attest };
		witness_cli::attest(self.service(), self.key()?, nonce, attest).or_else(|e| error("invalid_input", e))
	}

	/// Build `action`'s op, with `nonce` if it's one that's signed.
	fn build(&self, view: &View, journal: &Journal, action: &Action, nonce: u64) -> Result<(Built, bool)> {
		let service = self.service();
		Ok(match action {
			Action::CreateBounty { terms } => {
				let terms = BountyTerms::decode_all(&mut &terms.0[..]).or_else(|_| error("internal", "the journal's terms don't decode"))?;
				(witness_cli::create_bounty(service, self.key()?, nonce, terms), true)
			},
			Action::Commit { bounty, commitment, .. } => (witness_cli::commit(service, self.key()?, nonce, *bounty, commitment.0), true),
			Action::Reveal { bounty, commit, .. } => {
				let Some(Action::Commit { witness, salt, trust, .. }) = journal.get(commit).map(|o| &o.action) else {
					return error("internal", "the journal has no such commitment");
				};
				let Some(b) = view.bounty(*bounty)? else { return refused("no such bounty") };
				(self.reveal(*bounty, &b.terms, trust, self.me()?, salt.0, witness.0.clone())?, false)
			},
			Action::Finalize { bounty } => (witness_cli::finalize(*bounty), false),
			Action::Reclaim { bounty } => (witness_cli::reclaim(service, self.key()?, nonce, *bounty), true),
			Action::Attest { check, params, claim, trust, witness, check_gas } => {
				let (_, subjects) = self.artifacts.need_claim(&claim.0)?;
				let attest = Attest {
					check: vec![],
					params: params.0.clone(),
					subjects,
					trust: vec![],
					witness: witness.0.clone(),
					check_gas: *check_gas,
				};
				(self.attest(nonce, &check.0, attest, trust)?.0, true)
			},
		})
	}

	/// Run `action` through the service's rules as they'd be applied now, and price it.
	pub fn preflight(&self, view: &View, journal: &Journal, action: &Action) -> Result<Preflight> {
		let me = self.me()?;
		let nonce = view.nonce(&me)?;
		let (built, signed) = self.build(view, journal, action, nonce)?;
		let said_yes = SaidYes { runner: &*self.runner, failed: RefCell::new(None) };
		let runner: &dyn Runner = if matches!(action, Action::Reveal { .. }) { &said_yes } else { &*self.runner };
		let (verified, gas) = rules::refine(built.op.clone(), &built.extrinsics, self.service(), runner)?;
		let failed = said_yes.failed.take();
		let gas = gas.filter(|_| failed.is_none());
		let warning = failed.map(|e| format!("the check, which accepted this witness before the commitment, couldn't be run again: {}", e.message));
		if let Verified::Rejected(rejection) = &verified {
			return error("rejected", rules::why(rejection));
		}
		let effects = match view.accumulate(verified.clone(), view.next())? {
			Ok(effects) => effects,
			Err(reason) => return refused(reason),
		};
		let cost = policy::cost(&effects, &me, |asset| view.balance(&me, asset))?;
		Ok(Preflight { built, verified, nonce: signed.then_some(nonce), cost, gas, effects, warning })
	}

	/// What the chain says became of `op`.
	fn fate(&self, view: &View, journal: &Journal, op: &Operation) -> Result<Fate> {
		let Some(signed) = &op.signed else { return Ok(Fate::Open) };
		let me = self.me()?;
		let landed = |bounty| Ok(Fate::Landed { bounty, note: None });
		// Another op took its nonce, so it can't land any more.
		let used = match signed.nonce {
			Some(nonce) => view.nonce(&me)? > nonce,
			None => false,
		};
		match &op.action {
			Action::CreateBounty { terms } if used => {
				for id in signed.next_bounty..view.next_bounty()? {
					let taken = journal.all().iter().any(|o| o.bounty == Some(id) && o.id != op.id);
					if !taken && view.bounty(id)?.is_some_and(|b| b.maker == me && b.terms.encode() == terms.0) {
						return landed(Some(id));
					}
				}
			},
			Action::Commit { bounty, commitment, .. } => {
				if view.get::<CommitRecord>(&StorageKey::Commitment(*bounty, commitment.0))?.is_some() {
					return landed(None);
				}
				// Once a commitment can't be revealed, anyone may delete it.
				let deletable = view.bounty(*bounty)?.is_some_and(|b| Phase::of(&b, view.slot).is_over());
				if used && deletable {
					return Ok(Fate::Landed { bounty: None, note: Some("it was never revealed, and its record is gone") });
				}
			},
			Action::Reveal { bounty, commitment, .. } => {
				if view.get::<CommitRecord>(&StorageKey::Commitment(*bounty, commitment.0))?.is_none() {
					let Some(b) = view.bounty(*bounty)? else { return Ok(Fate::Open) };
					// The record goes when it's revealed, or, once it can't be, when anyone deletes it.
					return Ok(match b.status {
						BountyStatus::Open | BountyStatus::Reclaimed => {
							Fate::Never("the commitment can no longer be revealed, and its record is gone".into())
						},
						BountyStatus::Revealing { ref leader, .. } | BountyStatus::Claimed { winner: ref leader, .. }
							if leader.commitment == commitment.0 =>
						{
							Fate::Landed { bounty: None, note: None }
						},
						_ => Fate::Landed { bounty: None, note: Some("another commitment leads. This one's record is gone: it was revealed, or it was too late to be and was deleted") },
					});
				}
			},
			Action::Finalize { bounty } => {
				if view.bounty(*bounty)?.is_some_and(|b| matches!(b.status, BountyStatus::Claimed { .. })) {
					return landed(None);
				}
			},
			Action::Reclaim { bounty } => {
				if view.bounty(*bounty)?.is_some_and(|b| b.status == BountyStatus::Reclaimed) {
					return landed(None);
				}
			},
			Action::Attest { claim, .. } => {
				if let Some(a) = view.get::<Attestation>(&StorageKey::Attestation(claim.0))? {
					if a.attester == me {
						return landed(None);
					}
					return Ok(Fate::Never("another account recorded the same attestation first".into()));
				}
			},
			_ => {},
		}
		if used {
			return Ok(Fate::Never("another operation used its nonce".into()));
		}
		let verified =
			Verified::decode_all(&mut &signed.verified.0[..]).or_else(|_| error("internal", "the journal's op doesn't decode"))?;
		Ok(match view.accumulate(verified, view.next())? {
			Err(reason) if FOR_GOOD.contains(&reason) => Fate::Never(reason.into()),
			_ => Fate::Open,
		})
	}
}

impl Server {
	/// Pick up what an earlier run left: ask again for approvals, and finish what was signed. What
	/// can't be finished now stays in the journal.
	pub fn recover(&mut self) {
		if self.recovered || self.cx.key.is_none() {
			return;
		}
		self.recovered = true;
		for op in self.journal.all().iter().filter(|o| o.state == State::AwaitingApproval) {
			let _ = self.cx.approvals.request(&op.id, &op.terms);
		}
		for id in self.in_flight() {
			let _ = self.drive(&id, 0);
		}
	}

	fn in_flight(&self) -> Vec<String> {
		self.journal.all().iter().filter(|o| o.state.in_flight()).map(|o| o.id.clone()).collect()
	}

	/// See that no signed op is in flight. They take consecutive nonces, and the next can't be signed
	/// while this one could still land.
	pub fn settle(&mut self) -> Result<()> {
		for id in self.in_flight() {
			if self.operation(&id)?.signed.as_ref().is_none_or(|s| s.nonce.is_none()) {
				continue;
			}
			self.drive(&id, RESEND)?;
			if self.operation(&id)?.state.in_flight() {
				return retryable("operation_in_flight", format!("operation {id} hasn't landed yet: see get_operation, and resume_operation"));
			}
		}
		self.revisit()
	}

	pub fn operation(&self, id: &str) -> Result<&Operation> {
		self.journal.get(id).map_or_else(|| error("no_such_operation", "the journal has no such operation"), Ok)
	}

	/// Record `plan`, whose preflight passed, and submit it unless it waits for approval. Returns
	/// the operation's id.
	pub fn execute(&mut self, plan: Plan, preflight: Preflight, approve: bool, idempotency: Option<(String, Hex)>) -> Result<String> {
		for hash in &plan.keep {
			self.cx.artifacts.keep(&self.cx.artifacts.need(hash, "an artifact")?)?;
		}
		for id in &plan.keep_claims {
			self.cx.artifacts.keep_claim(&self.cx.artifacts.need_claim(id)?)?;
		}
		let id = hex(&random::<8>()?);
		let mut terms = plan.terms;
		terms.insert("operation".into(), id.clone().into());
		terms.insert("tool".into(), plan.tool.into());
		terms.insert("cost".into(), crate::market::cost_json(&preflight.cost));
		let now = now();
		let mut op = Operation {
			id: id.clone(),
			seq: self.journal.next_seq(),
			tool: plan.tool.into(),
			state: State::AwaitingApproval,
			created: now,
			changed: now,
			idempotency,
			action: plan.action,
			terms: terms.into(),
			cost: preflight.cost.clone(),
			signed: None,
			sent: None,
			settled: false,
			reason: None,
			bounty: None,
			applied_at: None,
			disclosed: None,
		};
		if approve {
			self.journal.save(op.clone())?;
			crash_point("recorded");
			self.cx.approvals.request(&id, &op.terms)?;
		} else {
			self.sign(&mut op, preflight)?;
			self.drive(&id, 0)?;
		}
		Ok(id)
	}

	/// Put `op` on disk as `preflight` signed it. From here on it's always these bytes.
	fn sign(&mut self, op: &mut Operation, preflight: Preflight) -> Result<()> {
		let next_bounty = View::new(&mut *self.chain)?.next_bounty()?;
		op.signed = Some(Signed {
			nonce: preflight.nonce,
			payload: Bytes(preflight.built.payload()),
			extrinsics: self.journal.keep_extrinsics(&preflight.built.extrinsics)?,
			verified: Bytes(preflight.verified.encode()),
			// Its own bounty's id is this or a later one: the count only grows, and this was read
			// before the op was submitted.
			next_bounty,
		});
		op.state = State::Prepared;
		op.changed = now();
		self.journal.save(op.clone())?;
		crash_point("prepared");
		Ok(())
	}

	/// Look at what became of an op in flight, and submit it if it hasn't landed and wasn't sent in
	/// the last `resend` seconds. Returns with its fate known, or with it still in flight.
	pub fn drive(&mut self, id: &str, resend: u64) -> Result<()> {
		if !self.refresh(id)? {
			return Ok(());
		}
		let mut op = self.operation(id)?.clone();
		let recent = op.sent.is_some_and(|sent| (sent..sent.saturating_add(resend)).contains(&now()));
		let Some(signed) = op.signed.clone().filter(|_| !recent) else { return Ok(()) };
		let extrinsics = self.journal.extrinsics(&signed.extrinsics)?;
		let before = op.clone();
		// On disk first: if this is the last thing the server does, it may have landed.
		op.state = State::Submitted;
		op.sent = Some(now());
		op.changed = now();
		self.journal.save(op.clone())?;
		crash_point("submitted");
		let outcome = self.chain.submit(&signed.payload.0, &extrinsics);
		crash_point("sent");
		// The same bytes may have landed earlier, and been refused this time for just that.
		if !self.refresh(id)? {
			return Ok(());
		}
		match outcome {
			Ok(Submitted::Rejected(why)) => self.fail(id, format!("the chain refused it: {why}"), false),
			Ok(Submitted::Applied | Submitted::Unknown) => Ok(()),
			// This time nothing was sent. If that goes for every time, its fate is ours to say.
			Err(ChainError::Unusable(why)) if before.sent.is_none() => self.fail(id, format!("it can't be submitted: {why}"), true),
			Err(e) => {
				if before.state == State::Prepared {
					self.journal.save(before)?;
				}
				Err(e.into())
			},
		}
	}

	/// Settle an op in flight if the chain shows its fate. Returns whether it's still in flight.
	pub fn refresh(&mut self, id: &str) -> Result<bool> {
		let op = self.operation(id)?.clone();
		if !op.state.in_flight() {
			return Ok(false);
		}
		// A read-only server may not know whose it is.
		if self.cx.account.is_none() {
			return Ok(true);
		}
		let view = View::new(&mut *self.chain)?;
		let slot = view.slot;
		match self.cx.fate(&view, &self.journal, &op)? {
			Fate::Open => return Ok(true),
			Fate::Landed { bounty, note } => {
				let op = Operation { bounty, reason: note.map(str::to_string), applied_at: Some(slot), ..op };
				self.applied(op)?;
			},
			Fate::Never(why) => {
				self.fail(id, why, true)?;
				// If another op took its nonce, it may be one given up on when the chain refused it.
				self.revisit()?;
			},
		}
		Ok(false)
	}

	fn applied(&mut self, mut op: Operation) -> Result<()> {
		// Before it's called done, so that a crash here doesn't leave it out.
		if let Err(e) = self.publish(&op) {
			op.reason = Some(format!("it couldn't be put in the exchange: {}", e.message));
		}
		op.state = State::Applied;
		op.settled = true;
		op.changed = now();
		let nonce = op.signed.as_ref().and_then(|s| s.nonce);
		let id = op.id.clone();
		self.journal.save_done(op)?;
		// Whatever else had this nonce can't land now.
		let others: Vec<Operation> = self.journal.all().iter().filter(|o| o.id != id && unsettled(o) == nonce && nonce.is_some()).cloned().collect();
		for other in others {
			self.journal.save(Operation { settled: true, ..other })?;
		}
		Ok(())
	}

	/// What an op made public goes in the exchange, for those who need it.
	fn publish(&self, op: &Operation) -> Result<()> {
		if self.cx.key.is_none() {
			return Ok(());
		}
		match &op.action {
			Action::Reveal { commit, .. } => {
				if let Some(Action::Commit { witness, .. }) = self.journal.get(commit).map(|o| &o.action) {
					self.cx.artifacts.keep(&witness.0)?;
					self.cx.artifacts.publish(&witness.0)?;
				}
			},
			Action::Attest { claim, .. } => {
				self.cx.artifacts.publish_claim(&self.cx.artifacts.need_claim(&claim.0)?)?;
			},
			_ => {},
		}
		Ok(())
	}

	fn fail(&mut self, id: &str, why: String, settled: bool) -> Result<()> {
		let op = Operation { state: State::Failed, settled, reason: Some(why), changed: now(), ..self.operation(id)?.clone() };
		self.journal.save_done(op)?;
		Ok(())
	}

	/// Look again at ops the chain refused that could have applied since.
	fn revisit(&mut self) -> Result<()> {
		let failed: Vec<Operation> = self.journal.all().iter().filter(|o| unsettled(o).is_some()).cloned().collect();
		for op in failed {
			let view = View::new(&mut *self.chain)?;
			let slot = view.slot;
			match self.cx.fate(&view, &self.journal, &op)? {
				Fate::Open => {},
				Fate::Landed { bounty, .. } => {
					let reason = Some("the chain refused it at first, and it applied later".into());
					self.applied(Operation { bounty, reason, applied_at: Some(slot), ..op })?;
				},
				Fate::Never(_) => self.journal.save(Operation { settled: true, ..op })?,
			}
		}
		Ok(())
	}

	/// Go on with operation `id`: sign it if the operator has approved it, or see it through if it
	/// was signed.
	pub fn resume(&mut self, id: &str) -> Result<()> {
		let mut op = self.operation(id)?.clone();
		if op.state.in_flight() {
			return self.drive(id, 0);
		}
		if op.state != State::AwaitingApproval {
			return Ok(());
		}
		match self.cx.approvals.decision(id, &op.terms)? {
			None => return Ok(()),
			Some(false) => {
				op.state = State::Denied;
				op.settled = true;
				op.changed = now();
				self.journal.save(op)?;
				self.cx.approvals.settle(id);
				return Ok(());
			},
			Some(true) => {},
		}
		// The policy may have changed since, and so may the chain.
		policy::check_tool(&self.cx.config.policy, &op.tool)?;
		self.settle()?;
		let view = View::new(&mut *self.chain)?;
		let preflight = match self.cx.preflight(&view, &self.journal, &op.action) {
			// It'll never do. One that's early, or short of funds, may yet.
			Err(e) if matches!(e.code, "bounty_not_open" | "rejected") || FOR_GOOD.iter().any(|r| e.message.ends_with(r)) => {
				self.fail(id, e.message, true)?;
				self.cx.approvals.settle(id);
				return Ok(());
			},
			preflight => preflight?,
		};
		if preflight.cost.iter().any(|(asset, amount)| op.cost.get(asset).is_none_or(|approved| amount > approved)) {
			self.fail(id, "it now costs more than was approved: ask for it again".into(), true)?;
			self.cx.approvals.settle(id);
			return Ok(());
		}
		let time = now();
		policy::check_cost(&self.cx.config.policy, &preflight.cost, |asset| self.journal.spent(asset, time, Some(id)))?;
		self.sign(&mut op, preflight)?;
		self.cx.approvals.settle(id);
		self.drive(id, 0)
	}
}

/// The nonce of an op that failed, but could still apply if somebody sent it again.
fn unsettled(op: &Operation) -> Option<u64> {
	if op.state == State::Failed && !op.settled { op.signed.as_ref()?.nonce } else { None }
}
