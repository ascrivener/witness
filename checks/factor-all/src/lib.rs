//! Sample check: the witness is a nontrivial factor of each of several numbers. Each number is a
//! `factor-check` bounty of its own, so this one can be solved by buying its parts.
//!
//! Params: the k numbers, 16 little-endian bytes each, k at least 1. Witness: their factors, in
//! order, 8 little-endian bytes each.

#![cfg_attr(not(test), no_std)]

fn check(params: &[u8], x: &[u8]) -> bool {
	params.len() % 16 == 0 &&
		x.len() % 8 == 0 &&
		!params.is_empty() &&
		params.len() / 16 == x.len() / 8 &&
		params.chunks_exact(16).zip(x.chunks_exact(8)).all(|(n, d)| {
			let (Ok(n), Ok(d)) = (<[u8; 16]>::try_from(n), <[u8; 8]>::try_from(d)) else {
				return false;
			};
			let n = u128::from_le_bytes(n);
			let d = u64::from_le_bytes(d) as u128;
			d > 1 && d < n && n % d == 0
		})
}

witness_check::declare_check!(check);

#[cfg(test)]
mod tests {
	use super::check;

	const P: u64 = 2_305_843_009_213_693_951;
	const Q: u64 = 4_294_967_291;

	fn numbers(n: &[u128]) -> Vec<u8> {
		n.iter().flat_map(|n| n.to_le_bytes()).collect()
	}

	fn factors(d: &[u64]) -> Vec<u8> {
		d.iter().flat_map(|d| d.to_le_bytes()).collect()
	}

	fn accepts(n: &[u128], d: &[u64]) -> bool {
		check(&numbers(n), &factors(d))
	}

	const N: [u128; 3] = [P as u128 * Q as u128, 15, 21];

	#[test]
	fn accepts_a_factor_of_each() {
		assert!(accepts(&N, &[P, 3, 7]));
		assert!(accepts(&N, &[Q, 5, 3]));
		assert!(accepts(&N[..1], &[Q]));
	}

	#[test]
	fn rejects_one_wrong_factor_anywhere() {
		let right = [P, 3, 7];
		for i in 0..right.len() {
			// Zero, the two trivial factors (the first number doesn't fit a factor), and no factor.
			for wrong in [0, 1, N[i] as u64, 11] {
				let mut d = right;
				d[i] = wrong;
				assert!(!accepts(&N, &d), "{wrong} for number {i}");
			}
		}
		assert!(!accepts(&N, &[P, 7, 3]), "out of order");
	}

	#[test]
	fn rejects_numbers_with_no_nontrivial_factor() {
		for n in [0, 1, 2, 7] {
			for d in 0..=n as u64 + 1 {
				assert!(!accepts(&[n], &[d]), "{d} for {n}");
			}
		}
	}

	#[test]
	fn rejects_wrong_lengths() {
		assert!(!check(&[], &[]), "no numbers");
		assert!(!accepts(&N, &[]));
		assert!(!accepts(&[], &[3]));
		assert!(!accepts(&N, &[P, 3]), "too few");
		assert!(!accepts(&N, &[P, 3, 7, 7]), "too many");
		let (n, d) = (numbers(&N), factors(&[P, 3, 7]));
		assert!(check(&n, &d));
		for cut in 1..16 {
			assert!(!check(&n[..n.len() - cut], &d), "params short by {cut}");
		}
		for cut in 1..8 {
			assert!(!check(&n, &d[..d.len() - cut]), "witness short by {cut}");
		}
		assert!(!check(&[&n[..], &[0]].concat(), &d));
		assert!(!check(&n, &[&d[..], &[0]].concat()));
	}
}
