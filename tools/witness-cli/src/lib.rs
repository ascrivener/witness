//! Builds witness ops and the extrinsics they travel with, for the `witness` binary and for
//! programs that take part in the market themselves. Nothing here reads or writes files, and only
//! the ops an account authorizes take its key.

use codec::Encode;
use ed25519_dalek::{Signer, SigningKey};
use witness_types::{
	AccountId, Amount, AttestationClaim, AttestationId, BlobAt, BlobHash, BlobRef, Blobs, BountyId, BountyTerms, Citations, Gas,
	Hash, Op, TrustedRef, Witness, blake2b256, merkle,
};

/// The longest witness put in an op itself; a longer one is an extrinsic, as a work package's
/// payloads have little room.
pub const INLINE_WITNESS: usize = 1024;

/// An op, and its work item's extrinsics in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Built {
	pub op: Op,
	pub extrinsics: Vec<Vec<u8>>,
}

impl Built {
	/// The work item's payload.
	pub fn payload(&self) -> Vec<u8> {
		self.op.encode()
	}
}

impl From<Op> for Built {
	/// An op that has no extrinsics.
	fn from(op: Op) -> Self {
		Built { op, extrinsics: vec![] }
	}
}

/// An attestation's claim and its subjects, which citing it needs. Encoded, it's what a claim file
/// holds.
pub type Cited = (AttestationClaim, Blobs);

/// A blob of a bounty, with what a reveal needs of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Blob {
	/// This entry (from 0) of an attestation's subjects.
	Attested(Cited, u32),
	Plain(Vec<u8>),
}

impl Blob {
	/// How the bounty's terms name it.
	pub fn reference(&self) -> BlobRef {
		match self {
			Blob::Attested((claim, _), entry) => BlobRef::Attested { attestation: claim.id(), entry: *entry },
			Blob::Plain(data) => BlobRef::Blob(blob_hash(data)),
		}
	}
}

pub fn blob_hash(data: &[u8]) -> BlobHash {
	BlobHash { hash: blake2b256(data), len: data.len() as u32 }
}

pub fn mint(to: AccountId, amount: Amount) -> Built {
	Op::Mint { to, amount }.into()
}

pub fn create_bounty(service: u32, maker: &SigningKey, nonce: u64, terms: BountyTerms) -> Built {
	let maker_id = maker.verifying_key().to_bytes();
	let message = witness_types::create_message(service, &maker_id, nonce, &terms);
	let signature = maker.sign(&message).to_bytes();
	Op::CreateBounty { maker: maker_id, nonce, terms, signature }.into()
}

/// Commit to `commitment`, made with `witness_types::commitment`. The committer pays the deposit,
/// and needn't be the hunter.
pub fn commit(service: u32, committer: &SigningKey, nonce: u64, bounty_id: BountyId, commitment: Hash) -> Built {
	let committer_id = committer.verifying_key().to_bytes();
	let message = witness_types::commit_message(service, bounty_id, &committer_id, nonce, &commitment);
	let signature = committer.sign(&message).to_bytes();
	Op::Commit { bounty_id, committer: committer_id, nonce, commitment, signature }.into()
}

/// What a reveal is made of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reveal {
	pub bounty_id: BountyId,
	/// The check blob.
	pub check: Vec<u8>,
	pub params: Vec<u8>,
	/// The bounty's blobs, in order.
	pub blobs: Vec<Blob>,
	/// More attested subjects to trust, beyond the bounty's own.
	pub trust: Vec<(Cited, u32)>,
	/// The bounty's.
	pub check_gas: Gas,
	pub hunter: AccountId,
	pub salt: Hash,
	pub witness: Vec<u8>,
}

/// Reveal a committed witness. Nobody signs it: the commitment names the hunter. Fails if a claim
/// has no such entry.
pub fn reveal(reveal: Reveal) -> Result<Built, String> {
	// Extrinsic 0 is the check, whole; 1 the plain blobs, then the trusted subjects; 2 the
	// citations, if any; then the witness, if it's long.
	let Reveal { bounty_id, check, params, blobs, trust, check_gas, hunter, salt, witness } = reveal;
	let check_hash = blake2b256(&check);
	let references = blobs.iter().map(Blob::reference).collect();
	let mut given = Blobs::new();
	let mut subjects = Vec::new();
	let mut plain = Vec::new();
	for blob in blobs {
		match blob {
			Blob::Attested(cited, entry) => subjects.push((cited, entry)),
			Blob::Plain(data) => {
				plain.push(BlobAt { extrinsic: 1, index: given.len() as u32 });
				given.push(data);
			},
		}
	}
	subjects.extend(trust);
	let citations = cite(&subjects, 1, &mut given)?;
	let mut extrinsics = vec![check, given.encode()];
	let citations = add_citations(&mut extrinsics, citations);
	let witness = add_witness(&mut extrinsics, witness);
	let op = Op::Reveal {
		bounty_id,
		check_hash,
		params,
		blobs: references,
		check: 0,
		plain,
		citations,
		check_gas,
		hunter,
		salt,
		witness,
	};
	Ok(Built { op, extrinsics })
}

pub fn finalize(bounty_id: BountyId) -> Built {
	Op::Finalize { bounty_id }.into()
}

pub fn reclaim(service: u32, maker: &SigningKey, nonce: u64, bounty_id: BountyId) -> Built {
	let maker_id = maker.verifying_key().to_bytes();
	let message = witness_types::reclaim_message(service, bounty_id, &maker_id, nonce);
	let signature = maker.sign(&message).to_bytes();
	Op::Reclaim { bounty_id, maker: maker_id, nonce, signature }.into()
}

/// What an attestation is made of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attest {
	/// The check blob.
	pub check: Vec<u8>,
	pub params: Vec<u8>,
	/// The blobs to attest, in order.
	pub subjects: Blobs,
	/// Subjects of earlier attestations to trust.
	pub trust: Vec<(Cited, u32)>,
	/// Evidence for the check, or empty.
	pub witness: Vec<u8>,
	pub check_gas: Gas,
}

/// Attest subjects. Also returns what citing the attestation later needs, which the chain doesn't
/// keep. Fails if a claim has no such entry.
pub fn attest(service: u32, attester: &SigningKey, nonce: u64, attest: Attest) -> Result<(Built, Cited), String> {
	// Extrinsic 0 is the check, whole; 1 the subjects; 2 the trusted subjects; 3 the citations, if
	// any; then the witness, if it's long.
	let Attest { check, params, subjects, trust, witness, check_gas } = attest;
	let check_hash = blake2b256(&check);
	let mut given = Blobs::new();
	let citations = cite(&trust, 2, &mut given)?;
	let parents: Vec<AttestationId> = citations.claims.iter().map(AttestationClaim::id).collect();
	let claim = AttestationClaim {
		check_hash,
		params_hash: blake2b256(&params),
		subjects_root: merkle::root(&leaves(&subjects)),
		subject_count: subjects.len() as u32,
		parents_root: witness_types::parents_root(&parents),
	};
	let mut extrinsics = vec![check, subjects.encode(), given.encode()];
	let citations = add_citations(&mut extrinsics, citations);
	let witness = add_witness(&mut extrinsics, witness);
	let attester_id = attester.verifying_key().to_bytes();
	let message = witness_types::attest_message(service, &attester_id, nonce, &claim.id());
	let signature = attester.sign(&message).to_bytes();
	let op = Op::Attest {
		attester: attester_id,
		nonce,
		check_hash,
		check: 0,
		params,
		subjects: 1,
		citations,
		witness,
		check_gas,
		signature,
	};
	Ok((Built { op, extrinsics }, (claim, subjects)))
}

fn leaves(subjects: &Blobs) -> Vec<Hash> {
	subjects.iter().map(|s| merkle::leaf(&blake2b256(s))).collect()
}

/// The citations for trusting `subjects`, entries of attestations: each claim once, and a
/// reference a subject. The subjects are added to `blobs`, which is to be extrinsic `extrinsic`.
pub fn cite(subjects: &[(Cited, u32)], extrinsic: u8, blobs: &mut Blobs) -> Result<Citations, String> {
	let mut ids: Vec<AttestationId> = Vec::new();
	let mut claims = Vec::new();
	let mut trusted = Vec::new();
	for ((claim, list), entry) in subjects {
		let id = claim.id();
		let i = ids.iter().position(|i| *i == id).unwrap_or_else(|| {
			ids.push(id);
			claims.push(claim.clone());
			ids.len() - 1
		});
		let subject = list.get(*entry as usize).ok_or_else(|| format!("the claim has no subject {entry}"))?;
		let blob = BlobAt { extrinsic, index: blobs.len() as u32 };
		blobs.push(subject.clone());
		trusted.push(TrustedRef { claim: i as u16, entry: *entry, blob, path: merkle::path(&leaves(list), *entry as usize) });
	}
	Ok(Citations { claims, trusted })
}

/// Citations go in an extrinsic of their own, the next, if there are any.
fn add_citations(extrinsics: &mut Vec<Vec<u8>>, citations: Citations) -> Option<u8> {
	if citations.claims.is_empty() && citations.trusted.is_empty() {
		return None;
	}
	extrinsics.push(citations.encode());
	Some(extrinsics.len() as u8 - 1)
}

/// A long witness goes in an extrinsic of its own, the next.
fn add_witness(extrinsics: &mut Vec<Vec<u8>>, witness: Vec<u8>) -> Witness {
	if witness.len() <= INLINE_WITNESS {
		return Witness::Inline(witness);
	}
	extrinsics.push(witness);
	Witness::Extrinsic(extrinsics.len() as u8 - 1)
}

/// Lowercase hex, with no prefix.
pub fn to_hex(bytes: &[u8]) -> String {
	bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Hex, with or without a `0x` prefix.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
	let s = s.strip_prefix("0x").unwrap_or(s);
	// Slicing by twos needs one byte a character.
	if s.len() % 2 != 0 || !s.is_ascii() {
		return None;
	}
	(0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

#[cfg(test)]
mod tests;
