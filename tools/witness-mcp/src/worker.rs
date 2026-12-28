//! Running checks. A check is a stranger's program: it runs in PolkaVM, in a child process with no
//! environment, no key and no files of the server's, held to limits on memory and time and killed
//! at a deadline. What the child says is one of two things: how the check ended, or that it
//! couldn't be run, which is never a no.

use crate::{
	config::CheckLimits,
	error::{Result, error, retryable},
};
use codec::{DecodeAll, Encode};
use std::{
	ffi::OsStr,
	io::{Read, Write},
	os::unix::process::ExitStatusExt,
	path::{Path, PathBuf},
	process::{Command, Stdio},
	sync::mpsc,
	thread,
	time::Duration,
};
use witness_sim::CheckError;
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

impl Runner for Worker {
	fn run(&self, blob: &[u8], args: &[u8], gas: Gas) -> Result<Ran> {
		let CheckLimits { gas: most, seconds, memory_mb } = self.limits;
		let answer = match child(&self.program, "check-worker", &[], (gas.min(most), blob, args).encode(), self.limits) {
			Ok(answer) => std::result::Result::<Ran, String>::decode_all(&mut &answer[..]).unwrap_or(Err("it gave no answer".into())),
			Err(Died::TimedOut) => {
				return error(
					"check_timeout",
					format!("the check was still running after {seconds} seconds, the most the operator lets one run here"),
				);
			},
			// Nearly always memory: the interpreter's own, which the check's use of its pages drives.
			Err(Died::Crashed) => {
				return error(
					"check_crashed",
					format!("the check's process died: it probably needs more than the {memory_mb} MB the operator lets one use here"),
				);
			},
			Err(Died::NotRun(why)) => Err(why),
		};
		let ran = answer.or_else(|why| retryable("check_not_run", format!("the check couldn't be run: {why}")))?;
		if gas > most && ran.0 == Err(Rejection::CheckFailed(CheckFailure::OutOfGas)) {
			return error(
				"check_over_limit",
				format!("the check may use {gas} gas and used the {most} the operator lets one use here, so its answer isn't known"),
			);
		}
		Ok(ran)
	}
}

/// Why a child gave no answer.
pub enum Died {
	NotRun(String),
	TimedOut,
	Crashed,
}

/// The most of a child's answer that's read. An honest one is a few bytes.
const MAX_ANSWER: u64 = 4096;

/// Run `program` as `command MEMORY_MB SECONDS ARGS...`, which holds itself to those limits (see
/// [`limit_self`]), give it `input`, and return what it answers by the deadline.
pub fn child(
	program: &Path,
	command: &str,
	args: &[&OsStr],
	input: Vec<u8>,
	CheckLimits { seconds, memory_mb, .. }: CheckLimits,
) -> std::result::Result<Vec<u8>, Died> {
	// The interpreter charges the same gas as the recompiler, and needs nothing of the kernel that a
	// container may not give.
	let backend = std::env::var_os("POLKAVM_BACKEND").unwrap_or_else(|| "interpreter".into());
	let mut child = Command::new(program)
		.args([command, &memory_mb.to_string(), &seconds.to_string()])
		.args(args)
		.env_clear()
		.env("POLKAVM_BACKEND", backend)
		.current_dir("/")
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::null())
		.spawn()
		.map_err(|e| Died::NotRun(e.to_string()))?;
	let (mut stdin, stdout) = (child.stdin.take().expect("piped"), child.stdout.take().expect("piped"));
	// Both on threads: a child that neither reads nor writes must not hold the server past the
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
	// It has closed its output, or run out of time: either way it has nothing more to do.
	if answer.is_err() {
		let _ = child.kill();
	}
	let status = child.wait();
	let _ = (writer.join(), reader.join());
	match (answer, status) {
		(Err(_), _) => Err(Died::TimedOut),
		(_, Err(e)) => Err(Died::NotRun(e.to_string())),
		(Ok(answer), Ok(status)) if status.success() => Ok(answer),
		(_, Ok(status)) if status.signal() == Some(libc::SIGXCPU) => Err(Died::TimedOut),
		_ => Err(Died::Crashed),
	}
}

fn limit(resource: libc::__rlimit_resource_t, value: u64) -> std::io::Result<()> {
	limit_between(resource, value, value)
}

fn limit_between(resource: libc::__rlimit_resource_t, soft: u64, hard: u64) -> std::io::Result<()> {
	let limit = libc::rlimit { rlim_cur: soft as _, rlim_max: hard as _ };
	// SAFETY: `limit` outlives the call, which only reads it.
	if unsafe { libc::setrlimit(resource, &limit) } != 0 {
		return Err(std::io::Error::last_os_error());
	}
	Ok(())
}

/// Hold this process, a child, to its limits. Before it reads anything of a stranger's.
pub fn limit_self(memory_mb: u64, seconds: u64) -> std::io::Result<()> {
	#[cfg(target_os = "linux")]
	// SAFETY: a plain system call. If the server dies, so does the child.
	unsafe {
		libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL)
	};
	limit(libc::RLIMIT_CORE, 0)?;
	limit(libc::RLIMIT_AS, memory_mb.saturating_mul(1 << 20))?;
	// At the hard limit the kernel sends SIGKILL, which looks like running out of memory. The soft
	// one's SIGXCPU says what it was.
	limit_between(libc::RLIMIT_CPU, seconds, seconds.saturating_add(1))
}

/// `check-worker MEMORY_MB SECONDS`, with the gas, check and arguments on stdin.
pub fn main(memory_mb: u64, seconds: u64) -> std::io::Result<()> {
	limit_self(memory_mb, seconds)?;
	// It writes no files.
	limit(libc::RLIMIT_FSIZE, 0)?;
	let mut input = Vec::new();
	std::io::stdin().lock().read_to_end(&mut input)?;
	let (gas, blob, args) = <(Gas, Vec<u8>, Vec<u8>)>::decode_all(&mut &input[..]).map_err(std::io::Error::other)?;
	drop(input);
	let ran: std::result::Result<Ran, String> = match witness_sim::run_check(&blob, &args, gas) {
		Ok(run) => Ok((run.result.map_err(Rejection::CheckFailed), run.gas_used)),
		Err(CheckError::CouldntRun(why)) => Err(why),
		Err(e) => Ok((Err(e.rejection()), 0)),
	};
	std::io::stdout().lock().write_all(&ran.encode())
}
