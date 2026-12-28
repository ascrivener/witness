//! Asking the operator. A request is a file in `state_dir/requests`, which anyone may read; the
//! answer is one in `approvals_dir`, which only the operator should be able to write. The answer
//! names the terms by their digest, so it's no answer to any others.

use crate::{
	error::{Result, error},
	files::{TEMP, hex, read_regular, write_atomic},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
	fs, io,
	path::{Path, PathBuf},
};
use witness_types::blake2b256;

const MAX_LEN: u64 = 1 << 20;

pub struct Approvals {
	requests: PathBuf,
	decisions: PathBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
	operation: String,
	/// The digest of the request approved or denied.
	terms: String,
	approved: bool,
}

fn digest(request: &Value) -> String {
	hex(&blake2b256(request.to_string().as_bytes()))
}

/// Operation ids are hex, so one is safe in a path.
fn is_id(id: &str) -> bool {
	!id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Approvals {
	pub fn new(state_dir: &Path, approvals_dir: &Path) -> Approvals {
		Approvals { requests: state_dir.join("requests"), decisions: approvals_dir.into() }
	}

	pub fn request(&self, id: &str, request: &Value) -> io::Result<()> {
		fs::create_dir_all(&self.requests)?;
		write_atomic(&self.requests.join(id), serde_json::to_string_pretty(request)?.as_bytes(), 0o644)
	}

	/// The request is settled.
	pub fn settle(&self, id: &str) {
		let _ = fs::remove_file(self.requests.join(id));
	}

	/// The operator's answer to `request`, if there is one.
	pub fn decision(&self, id: &str, request: &Value) -> Result<Option<bool>> {
		let data = match read_regular(&self.decisions.join(id), MAX_LEN) {
			Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
			data => data?,
		};
		let bad = || error("bad_approval", "the operator's answer isn't for these terms: ask them to answer again");
		let Ok(d) = serde_json::from_slice::<Decision>(&data) else { return bad() };
		if d.operation != id || d.terms != digest(request) {
			return bad();
		}
		Ok(Some(d.approved))
	}

	/// The requests waiting, for the operator: id, request, and the answer so far.
	pub fn pending(&self) -> io::Result<Vec<(String, Value, Option<bool>)>> {
		let entries = match fs::read_dir(&self.requests) {
			Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
			entries => entries?,
		};
		let mut out = Vec::new();
		for entry in entries {
			let id = entry?.file_name().to_string_lossy().into_owned();
			if id.starts_with(TEMP) || !is_id(&id) {
				continue;
			}
			let request = self.read_request(&id)?;
			let decision = self.decision(&id, &request).unwrap_or(None);
			out.push((id, request, decision));
		}
		Ok(out)
	}

	fn read_request(&self, id: &str) -> io::Result<Value> {
		Ok(serde_json::from_slice(&read_regular(&self.requests.join(id), MAX_LEN)?)?)
	}

	/// Answer request `id`, and return it: what was approved or denied is exactly this.
	pub fn decide(&self, id: &str, approved: bool) -> std::result::Result<Value, String> {
		if !is_id(id) {
			return Err(format!("{id:?} is not an operation's id"));
		}
		let request = self.read_request(id).map_err(|e| match e.kind() {
			io::ErrorKind::NotFound => format!("no operation {id} is waiting for approval"),
			_ => format!("cannot read request {id}: {e}"),
		})?;
		let decision = Decision { operation: id.into(), terms: digest(&request), approved };
		let failed = |e: io::Error| format!("{}: {e}", self.decisions.display());
		fs::create_dir_all(&self.decisions).map_err(failed)?;
		let data = serde_json::to_vec(&decision).map_err(|e| e.to_string())?;
		write_atomic(&self.decisions.join(id), &data, 0o644).map_err(failed)?;
		Ok(request)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::files::testing::TempDir;
	use serde_json::json;

	#[test]
	fn an_answer_is_for_exactly_its_terms() {
		let dir = TempDir::new();
		let a = Approvals::new(&dir.join("state"), &dir.join("approvals"));
		let (terms, others) = (json!({ "reward": "300" }), json!({ "reward": "3000" }));
		a.request("ab", &terms).unwrap();
		a.request("cd", &terms).unwrap();
		assert_eq!(a.decision("ab", &terms).unwrap(), None);
		assert_eq!(a.decide("ab", true).unwrap(), terms);
		assert_eq!(a.decision("ab", &terms).unwrap(), Some(true));
		assert_eq!(a.decision("ab", &others).unwrap_err().code, "bad_approval");
		// Another operation's answer, copied over, is no answer to this one.
		fs::copy(dir.join("approvals/ab"), dir.join("approvals/cd")).unwrap();
		assert_eq!(a.decision("cd", &terms).unwrap_err().code, "bad_approval");
		a.decide("cd", false).unwrap();
		assert_eq!(a.decision("cd", &terms).unwrap(), Some(false));
		assert_eq!(a.pending().unwrap().len(), 2);
		a.settle("ab");
		assert!(a.decide("ab", true).unwrap_err().contains("no operation"));
		assert!(a.decide("../state/requests/cd", true).is_err());
	}
}
