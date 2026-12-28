//! The expected hashes come from the `witness` binary as it was before this library, given the
//! same inputs: what it printed, and the files it wrote.

use super::*;
use codec::Decode;
use witness_types::{Asset, Citations};

fn key(seed: &str) -> SigningKey {
	SigningKey::from_bytes(&blake2b256(seed.as_bytes()))
}

fn account(seed: &str) -> AccountId {
	key(seed).verifying_key().to_bytes()
}

const SALT: Hash = [0x11; 32];

/// A hash of everything an op gives: the hashes of its payload, its extrinsics and its claim.
fn digest(built: &Built, cited: Option<&Cited>) -> String {
	let mut all = blake2b256(&built.payload()).to_vec();
	for extrinsic in &built.extrinsics {
		all.extend(blake2b256(extrinsic));
	}
	if let Some(cited) = cited {
		all.extend(blake2b256(&cited.encode()));
	}
	to_hex(&blake2b256(&all))
}

fn attestation(params: &[u8], subjects: &[&[u8]], trust: Vec<(Cited, u32)>, witness: usize) -> (Built, Cited) {
	let attest = Attest {
		check: b"check".to_vec(),
		params: params.to_vec(),
		subjects: subjects.iter().map(|s| s.to_vec()).collect(),
		trust,
		witness: vec![b'w'; witness],
		check_gas: 900,
	};
	super::attest(7, &key("ann"), 3, attest).unwrap()
}

/// Three attestations: A of subjects 0 to 2, B of 3 trusting A, and C of 4 twice trusting both.
fn claims() -> [(Built, Cited); 3] {
	let a = attestation(b"", &[b"subject 0", b"subject 1", b"subject 2"], vec![], 0);
	let b = attestation(b"p", &[b"subject 3"], vec![(a.1.clone(), 1), (a.1.clone(), 2)], 1024);
	let trust = vec![(b.1.clone(), 0), (a.1.clone(), 0), (b.1.clone(), 0)];
	let c = attestation(b"", &[b"subject 4", b"subject 4"], trust, 1025);
	[a, b, c]
}

fn mixed_blobs(a: &Cited, b: &Cited) -> Vec<Blob> {
	vec![
		Blob::Plain(b"plain one".to_vec()),
		Blob::Attested(a.clone(), 1),
		Blob::Plain(b"plain two".to_vec()),
		Blob::Attested(b.clone(), 0),
	]
}

fn a_reveal(blobs: Vec<Blob>, trust: Vec<(Cited, u32)>, witness: usize) -> Reveal {
	Reveal {
		bounty_id: 5,
		check: b"check".to_vec(),
		params: b"p".to_vec(),
		blobs,
		trust,
		check_gas: 800,
		hunter: account("bob"),
		salt: SALT,
		witness: vec![b'w'; witness],
	}
}

#[test]
fn ops_without_extrinsics_are_as_before() {
	let [(_, a), (_, b), _] = claims();
	let check = blob_hash(b"check");
	let terms = BountyTerms {
		check_hash: check.hash,
		check_len: check.len,
		params: vec![1],
		blobs: mixed_blobs(&a, &b).iter().map(Blob::reference).collect(),
		asset: Asset { service: 9, id: 4 },
		reward: 50,
		check_gas: 800,
		expiry: 99,
		claim_window: 31,
		disclosure_window: 6,
		bind_claim: true,
	};
	let commitment = witness_types::commitment(5, &7u64.to_le_bytes(), &account("bob"), &SALT);
	for (built, expected) in [
		(mint(account("alice"), 5), "ac64db08ab655fa6498c4a1cb9705871f454c880b130c333913dc52e1b0e96a6"),
		(create_bounty(7, &key("alice"), 3, terms), "78d64932e98f74fa9db98f3a762425ad673dda7b14a73e838fad74a85e17c760"),
		(commit(7, &key("carol"), 3, 5, commitment), "1949e4bc07ba937ea05411d5466693dd6e4c63b64c308f8747d00b8b4d2e96a6"),
		(finalize(5), "8659840835ca420657c7d62d9099fedd949b5dab7fcda17a26f2bff14a4a4b31"),
		(reclaim(7, &key("alice"), 3, 5), "4ce5eb007aad34f17350231f6729241fab721d68e2058028028c7d83b5b054cb"),
	] {
		assert!(built.extrinsics.is_empty());
		assert_eq!(digest(&built, None), expected, "{:?}", built.op);
	}
}

#[test]
fn attestations_are_as_before() {
	let [a, b, c] = claims();
	let d = attestation(b"", &[b"subject 4"], vec![], 1025);
	for ((built, cited), extrinsics, expected) in [
		(a, 3, "fab8ccebdad9ae8a392ff1b74c62cb9fe942218576deba607434ad833038f231"),
		(b, 4, "84fc690145a1c271a24c5e862a666cea83345bd70a48df51c04d5ebce5a3763f"),
		(c, 5, "34446b4b44209dacba6e1231ff8a5637a31321fc6eac2a84a657c1cc190100cb"),
		(d, 4, "f1f81e9057c7576f12914fff488f94a363b51d8cade738eac9170b86b4981b56"),
	] {
		assert_eq!(built.extrinsics.len(), extrinsics);
		assert_eq!(digest(&built, Some(&cited)), expected);
	}
}

#[test]
fn reveals_are_as_before() {
	let [(_, a), (_, b), (_, c)] = claims();
	// Plain witnesses up to INLINE_WITNESS, and one byte more.
	let expected = [
		"7a316210253ae400cadbe8dd7e7a3c9b0d9473ea40cfa30ecde288e8069753c2",
		"824b04164a23359cfe95ce443bfe86e7274d12573613b9f0895500b664a17731",
		"d8e0a3b36174edc4e5b177bc28bbe56469f08f4a617b7466f805f3e54950fdea",
		"dae260611246a5d6b4d4ef25b1354644ca45b30f768b91bbebcee43f81a7b107",
		"9269cfb30307d1374e4878d195040e43a365f69119bdc2fa9c49f29e69808f24",
		"a54170668d5b741d620c815e18fa976895d3624f43a397f449679210be96be68",
		"7e7ebbab60ca90faf8be84b5057a72e822c950dfed5ed4c0a03a09799ce0189c",
		"8758aaa3d146cdbd2c844862d72179c05ea0b09ea10a03914aace0a6db396da3",
		"820d08f401c29dc279acb8aa8c4ffbf1e9a789a923a4e8aab149e763c644d3f4",
		"9a82e2034a7c8f883e83fbf88499181631bf07dc5b997e041ed25ebf64a0dbcb",
		"b26b756935ebf21049965e8036c92a49b9b15538861b407418f3aee424249b59",
		"028b9abbb812a5d9e61c439f2b18904eed51270696074f14ba68c6093167b40e",
	];
	let mut expected = expected.into_iter();
	for blobs in [vec![], vec![Blob::Plain(b"plain one".to_vec())], mixed_blobs(&a, &b)] {
		for trust in [vec![], vec![(a.clone(), 0), (c.clone(), 1)]] {
			for witness in [INLINE_WITNESS, INLINE_WITNESS + 1] {
				let built = reveal(a_reveal(blobs.clone(), trust.clone(), witness)).unwrap();
				assert_eq!(digest(&built, None), expected.next().unwrap(), "{} blobs, {} trusted, {witness}", blobs.len(), trust.len());
			}
		}
	}
}

#[test]
fn a_reveal_names_its_extrinsics() {
	let [(_, a), (_, b), _] = claims();
	let built = reveal(a_reveal(mixed_blobs(&a, &b), vec![(a.clone(), 0)], 1025)).unwrap();
	let Op::Reveal { check, plain, citations, witness, .. } = Op::decode(&mut &built.payload()[..]).unwrap() else { panic!() };
	let [x0, x1, x2, x3] = &built.extrinsics[..] else { panic!("{} extrinsics", built.extrinsics.len()) };
	assert_eq!((check, &x0[..]), (0, &b"check"[..]));
	let given = Blobs::decode(&mut &x1[..]).unwrap();
	let at = |b: &BlobAt| given[b.index as usize].clone();
	assert_eq!(plain.iter().map(at).collect::<Vec<_>>(), [b"plain one", b"plain two"]);
	assert_eq!(citations, Some(2));
	let Citations { claims, trusted } = Citations::decode(&mut &x2[..]).unwrap();
	assert_eq!(claims, [a.0, b.0], "each claim once");
	assert_eq!(trusted.iter().map(|t| at(&t.blob)).collect::<Vec<_>>(), [b"subject 1", b"subject 3", b"subject 0"]);
	assert_eq!((witness, x3.len()), (Witness::Extrinsic(3), 1025));
}

#[test]
fn citing_an_entry_a_claim_lacks_fails() {
	let [(_, a), ..] = claims();
	let missing = vec![(a.clone(), 3)];
	assert_eq!(reveal(a_reveal(vec![], missing.clone(), 1)).unwrap_err(), "the claim has no subject 3");
	assert!(reveal(a_reveal(vec![Blob::Attested(a, 3)], vec![], 1)).is_err());
	let attest = Attest { check: vec![], params: vec![], subjects: vec![], trust: missing, witness: vec![], check_gas: 1 };
	assert!(super::attest(7, &key("ann"), 0, attest).is_err());
}

#[test]
fn hex_round_trips() {
	assert_eq!(to_hex(&[0, 0xab]), "00ab");
	assert_eq!(from_hex("0x00AB"), Some(vec![0, 0xab]));
	assert_eq!(from_hex(""), Some(vec![]));
	for bad in ["0", "0x0", "zz", "a\u{e9}b", "\u{20ac}\u{20ac}"] {
		assert_eq!(from_hex(bad), None, "{bad}");
	}
}
