//! Running checks. A check is a stranger's program: it runs in PolkaVM, in a child process with no
//! environment, no key and no files of the server's, held to limits on memory and time and killed
//! at a deadline. What the child says is one of two things: how the check ended, or that it
//! couldn't be run, which is never a no.

use crate::{
	config::CheckLimits,
	error::{Result, ToolError, error, retryable},
};
use codec::{DecodeAll, Encode};
use std::{
	io::{Read, Write},
	os::unix::process::ExitStatusExt,
	path::PathBuf,
	process::{Command, Stdio},
	sync::mpsc,
	thread,
	time::Duration,
};
use witness_types::{CheckFailure, Gas, Rejection};

/// How a check ended, and the gas it used.
pub type Ran = (std::result::Result<(), Rejection>, Gas);

pub trait Runner {
	/// Run check `blob` on `args` with at most `gas`. An error if it couldn't be run to its end.
	fn run(&self, blob: &[u8], args: &[u8], gas: Gas) -> Result<Ran>;
}

/// Runs each check in a `witness-mcp check-worker` of its own.
pub struct Worker {
	pub program: PathBuf,
	pub limits: CheckLimits,
}

/// The most of a worker's answer that's read. An honest one is a few bytes.
const MAX_ANSWER: u64 = 4096;

impl Runner for Worker {
	fn run(&self, blob: &[u8], args: &[u8], gas: Gas) -> Result<Ran> {
		let CheckLimits { gas: most, seconds, memory_mb } = self.limits;
		let ran = self.spawn((gas.min(most), blob, args).encode())?;
		if gas > most && ran.0 == Err(Rejection::CheckFailed(CheckFailure::OutOfGas)) {
			return error(
				"check_over_limit",
				format!("the check may use {gas} gas and used the {most} the operator lets one use here, so its answer isn't known"),
			);
		}
		let _ = (seconds, memory_mb);
		Ok(ran)
	}
}

impl Worker {
	fn spawn(&self, input: Vec<u8>) -> Result<Ran> {
		let CheckLimits { seconds, memory_mb, .. } = self.limits;
		// The interpreter charges the same gas as the recompiler, and needs nothing of the kernel
		// that a container may not give.
		let backend = std::env::var_os("POLKAVM_BACKEND").unwrap_or_else(|| "interpreter".into());
		let failed = |what: &str, e: std::io::Error| ToolError {
			code: "check_not_run",
			message: format!("cannot {what} the check worker: {e}"),
			retryable: true,
		};
		let mut child = Command::new(&self.program)
			.args(["check-worker", &memory_mb.to_string(), &seconds.to_string()])
			.env_clear()
			.env("POLKAVM_BACKEND", backend)
			.current_dir("/")
			.stdin(Stdio::piped())
			.stdout(Stdio::piped())
			.stderr(Stdio::null())
			.spawn()
			.map_err(|e| failed("start", e))?;
		let (mut stdin, stdout) = (child.stdin.take().expect("piped"), child.stdout.take().expect("piped"));
		// Both on threads: a worker that neither reads nor writes must not hold the server past the
		// deadline. Killing it ends them.
		let writer = thread::spawn(move || {
			let _ = stdin.write_all(&input);
		});
		let (tx, rx) = mpsc::channel();
		let reader = thread::spawn(move || {
			let mut answer = Vec::new();
			let _ = stdout.take(MAX_ANSWER).read_to_end(&mut answer);
			let _ = tx.send(answer);
		});
		let answer = rx.recv_timeout(Duration::from_secs(seconds));
		// It has answered, or run out of time: either way it has nothing more to do.
		let _ = child.kill();
		let status = child.wait().map_err(|e| failed("wait for", e))?;
		let _ = (writer.join(), reader.join());
		let timed_out = || {
			error("check_timeout", format!("the check was still running after {seconds} seconds, the most the operator lets one run here"))
		};
		let Ok(answer) = answer else { return timed_out() };
		match std::result::Result::<Ran, String>::decode_all(&mut &answer[..]) {
			Ok(Ok(ran)) => Ok(ran),
			Ok(Err(why)) => retryable("check_not_run", format!("the check couldn't be run: {why}")),
			Err(_) if status.signal() == Some(libc::SIGXCPU) => timed_out(),
			// Nearly always memory: the interpreter's own, which the check's use of its pages drives.
			Err(_) => error(
				"check_crashed",
				format!("the check worker died: the check probably needs more than the {memory_mb} MB the operator lets one use here"),
			),
		}
	}
}

fn limit(resource: libc::__rlimit_resource_t, value: u64) -> std::io::Result<()> {
	let limit = libc::rlimit { rlim_cur: value as _, rlim_max: value as _ };
	// SAFETY: `limit` outlives the call, which only reads it.
	if unsafe { libc::setrlimit(resource, &limit) } != 0 {
		return Err(std::io::Error::last_os_error());
	}
	Ok(())
}

/// The child: `check-worker MEMORY_MB SECONDS`, with the gas, check and arguments on stdin. Nothing
/// of a stranger's is read before the limits are set.
pub fn main(memory_mb: u64, seconds: u64) -> std::io::Result<()> {
	#[cfg(target_os = "linux")]
	// SAFETY: a plain system call. If the server dies, so does the check.
	unsafe {
		libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL)
	};
	limit(libc::RLIMIT_CORE, 0)?;
	limit(libc::RLIMIT_AS, memory_mb.saturating_mul(1 << 20))?;
	limit(libc::RLIMIT_CPU, seconds)?;
	// It writes no files.
	limit(libc::RLIMIT_FSIZE, 0)?;
	let mut input = Vec::new();
	std::io::stdin().lock().read_to_end(&mut input)?;
	let (gas, blob, args) = <(Gas, Vec<u8>, Vec<u8>)>::decode_all(&mut &input[..]).map_err(std::io::Error::other)?;
	drop(input);
	let ran = crate::sim::run_check(&blob, &args, gas);
	std::io::stdout().lock().write_all(&ran.encode())
}
