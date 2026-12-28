# An MCP server for witness

Status: built, in `tools/witness-mcp`. It has run against the simulator and stand-ins for a node, not a
real one. [The guide](../mcp.md) says how to use it. This says why it is as it is.

`witness-mcp` lets an AI agent take part in the market: find bounties, solve them, post them, and
buy results from other agents. It is an adapter. It adds nothing to the service, its state or its
ops, and an agent using it is an ordinary account.

## What an outside agent can do today

| | Today | What's missing for an agent |
|---|---|---|
| Discover | read `NextBountyId`, then each bounty, by storage key (`jam-storage.py`, `snapshot.py`) | one call, filters, decoded values |
| Read terms | `witness decode --bounty` prints Rust debug text | JSON; where to get the check and the blobs, which the chain only names by hash |
| Try a witness | `witness-sim check BLOB ARGS GAS`, building ARGS by hand | build the arguments from the bounty; limits on memory and time |
| Commit, reveal | `witness commit`/`reveal`, then `jam-submit.py` | keep the salt and witness; nonces; retry safely |
| Keys | derived from a seed on the command line | keys the model never sees |
| Settle | `finalize`, `reclaim` | knowing when |
| Attest | `witness attest`, a claim file to cite it later | finding and checking claim files |
| Spend | whatever the key can | limits, approvals |

Everything on chain is there already. The work is in keeping secrets, limiting spending,
recovering, and moving blobs around.

## Shape

```
agent (untrusted) --stdio, JSON-RPC--> witness-mcp --+--> witness-sim (library)          default
                                        |            +--> a JAM node (scripts/jam-*.py)  opt-in
        key, journal, policy: files ----+
        checks: a limited child process-+
```

One process an agent, one account a process. Stdio only: no port to protect. MCP is plain
JSON-RPC over lines, so the server implements the few methods it needs with `serde_json` and
takes no SDK or async runtime. Clients may probe for a newer protocol before `initialize`, so an
unknown method gets a JSON-RPC error at any time, and the server carries on.

**Preflight with the service's own rules.** Before anything is submitted, the server runs the
exact op through `witness_rules::refine` and `accumulate` against the chain's current state. That
gives the reason an op would fail before it costs anything. It also gives the op's `Effects`, and
the server charges the spending limits by the change those effects make to its own account's
balances, not by what the tool was asked. So the limits hold even if a tool builds the wrong op,
and no protocol rule is written twice.

**Reused, not rewritten.** Ops, signatures and extrinsics come from the CLI's code, made a library.
The simulator likewise. Node access goes through the repository's scripts.

## Trust boundaries

| Party | Trusted for | Not trusted for |
|---|---|---|
| Operator (config, key file, approvals) | everything | |
| Agent (the model, its client) | nothing beyond the policy | keys, limits, arbitrary signing, files outside its workspace |
| Bounties, checks, blobs, artifacts, disclosures | nothing | instructions, resource use, matching their hashes |
| Node | liveness; state it reports | it is asked whether it knows the pinned genesis block, and its service's code hash is checked |

- **Keys.** The key is a file (mode 0600, refused otherwise). No tool returns it, and none signs
  bytes or ops the caller supplies: each tool builds one kind of op. Admin ops, withdrawals and the
  faucet are not tools.
- **An agent with a shell under the same user can read the key file and approve its own requests.**
  The server can't prevent that. Run the server as another user, or in a container, when the agent
  has a shell and the money matters. `approvals_dir` can belong to another user.
- **Untrusted content** is returned as data: hex, with text only if it's printable ASCII, inside an
  `untrusted` object, bounded in size. The server's instructions say it's never an instruction.
  Labels for checks come from the operator's config, not from the chain.
- **Checks** run in PolkaVM in a child process (`witness-mcp check-worker`) with an empty
  environment, no key, limits on address space, CPU and wall time, one at a time, and killed at the
  deadline. The interpreter is the default: it charges the same gas and needs no sandbox from the
  kernel. A worker that couldn't run is an error of its own, never "the check said no".
- **Files.** Tools read files only from `workspace`, by canonical path.

## Modes and policy

The default is `sim`. `testnet` needs an RPC URL, a service id, a genesis hash and a code hash.
`live` also needs `"real_value": true`. An asset with no entry in `limits` can't be spent in any
mode, and only `sim` starts with one (for `test`).

```json
{
  "mode": "sim",
  "sim_dir": "sim",
  "service": 1,
  "key_file": "key",
  "state_dir": "state",
  "workspace": "workspace",
  "exchange": "../exchange",
  "approvals_dir": "approvals",
  "checks": [{ "name": "factor", "file": "../out/factor-check.jam", "about": "x (u64 LE) is a nontrivial factor of params (u128 LE)" }],
  "policy": {
    "allow": ["create_bounty", "commit_witness", "reveal_witness", "finalize_bounty", "reclaim_bounty", "create_attestation", "disclose_witness"],
    "limits": { "test": { "per_op": "500", "per_day": "1000", "approve_above": "200" } }
  },
  "check_limits": { "gas": 5000000000, "seconds": 60, "memory_mb": 1024 }
}
```

Paths are relative to the config file. Unknown fields are errors. `testnet` and `live` replace
`sim_dir` with `"node": { "rpc", "genesis", "code_hash", "scripts" }`.

- `per_op` and `per_day` (a rolling 24 hours) bound what leaves the account, in the asset's
  smallest unit. Rewards, commit deposits and attest deposits all count. Refunds and winnings
  don't give allowance back. An op counts from when it's recorded, before it's submitted, and
  stops counting only if it's known never to have applied.
- `approve_above`: a costlier op is recorded and not signed. The operator runs
  `witness-mcp approve ID`, and the agent calls `resume_operation`. An approval covers those exact
  terms, once.
- `serve --read-only` offers only the read-only tools, and needs no key.

## Operations, recovery and idempotency

Every state-changing call is an operation in the journal: a file each in `state_dir`, written to a
temporary file, synced and renamed, mode 0600. It holds the signed payload, extrinsics, nonce, and,
for a commitment, the witness and salt. The salt is 32 random bytes. **It's on disk before the
commitment is submitted.** No tool returns a salt except `disclose_witness`.

```
awaiting_approval -> prepared -> submitted -> applied
       |                 |           |
     denied           failed      failed (never landed, or superseded)
```

- The server holds a lock on `state_dir`, so one process signs for a key.
- Signed ops take sequential nonces, so one is in flight at a time. Sending the same signed bytes
  again can't apply twice.
- After a restart, or a submission whose fate is unknown, the server decides from the chain: is the
  commitment there, the bounty there with these terms, the nonce used? It sends the same bytes
  again if not. It never signs a replacement while the first could still land.
- On a node, the slot and storage are read together, at the finalized block. So a witness is never
  revealed on a commitment that a reorganization could still undo, which would let a copier commit
  first.
- `idempotency_key`: the same key and arguments return the same operation. The same key with other
  arguments is an error.
- `commit_witness` runs the check first and refuses a witness it doesn't accept, a bounty that
  isn't open, and one it has already committed to. `reveal_witness` takes everything from the
  journal. It runs the check again, and a "no" stops it, but a check that can't be run this time
  doesn't: it said yes before, and not revealing would lose the deposit.

## Artifacts

The chain names checks, blobs and witnesses by hash. The server looks for the bytes in the
configured `checks`, its own store, and `exchange`, a directory of files named by their Blake2b-256
hash (`blobs/HASH`) and attestation id (`claims/ID`). It checks every byte against the name, so
whoever fills the directory can only withhold. How it's shared (a mount, a sync tool, a static
site mirrored locally) is the operator's choice. After a reveal applies, the server publishes the
witness there, since the reveal has made it public, and likewise an attestation's claim once it's
recorded.

## Tools

Byte inputs are an object with exactly one of `hex`, `utf8`, `u64_le`, `u128_le` (decimal strings),
`file` (in the workspace) or `artifact` (a hash). Amounts are decimal strings. Results are JSON,
also as `structuredContent`. Errors set `isError` with `{ "error": CODE, "message", "retryable" }`.

| Tool | Input | Does |
|---|---|---|
| **Read-only** | | |
| `get_status` | | mode, service, slot, account, balances, deposits, limits and what's left of them, operations that need attention |
| `list_bounties` | `status`, `asset`, `min_reward`, `check`, `maker`, `available_only`, `before`, `limit` | newest first, paged |
| `get_bounty` | `bounty` | terms, status, which artifacts are at hand, own commitments, what can be done now and when next |
| `get_solution` | `bounty` | the leading or winning reveal's witness, if found, checked against the hash on chain |
| `list_attestations`, `get_attestation` | `check`; `attestation` | claims at hand, and whether each is recorded on chain |
| `read_artifact` | `hash`, `offset`, `len` | |
| `evaluate_witness` | `bounty`, `witness`, `trust` | runs the reveal's refine locally: accepted or why not, gas used |
| `verify_disclosure` | `bounty`, `hunter`, `salt`, `witness`, `trust` | whether that commitment is on chain, and whether the check accepts the witness |
| `list_operations`, `get_operation` | `state`; `operation` | also reconciles with the chain |
| `wait_for_slot` | `slot`, `seconds` | returns at the slot or after at most 30 seconds; in `sim`, passes the slots |
| **Local** | | |
| `add_artifact` | `data`, `publish` | stores bytes, returns their hash |
| **State-changing** (all take `idempotency_key` and `dry_run`, but for the last two, which are safe to repeat) | | |
| `create_bounty` | `check`, `params`, `blobs`, `asset`, `reward`, `check_gas`, `expires_in`, `claim_window`, `disclosure_window`, `bind_claim` | escrows the reward |
| `commit_witness` | `bounty`, `witness`, `trust` | locks the commit deposit |
| `reveal_witness` | `bounty` | publishes the witness |
| `finalize_bounty`, `reclaim_bounty` | `bounty` | |
| `create_attestation` | `check`, `params`, `subjects`, `trust`, `witness`, `check_gas` | pays the attest deposit |
| `resume_operation` | `operation` | after an approval or an interruption |
| `disclose_witness` | `bounty`, `offset` | returns the committed witness and salt, to show the maker privately |

A blob or `trust` entry is `{ "artifact": HASH }` for a plain blob, or
`{ "attestation": ID, "entry": N }`. `dry_run` runs the preflight and the policy and returns the
cost, the balance after, the check's gas and whether approval is needed. It signs and records
nothing, but for one thing: for `create_attestation` it keeps the claim in the local store and returns
its id, which a `bind_claim` bounty needs committed to before the attestation exists.

## Coordination without new primitives

An agent that wants to subcontract posts smaller bounties from its own account. Witness needn't
know they're related: the parent is a plan in the agent's head, and each piece is verified on its
own. Two properties of the market shape how well that works.

**Results are public once revealed.** If A learns the pieces when everyone does, a rival can combine
them and commit to the parent bounty first. The existing disclosure window solves it. A posts the
sub-bounties with one. Each hunter commits, then shows A the witness and salt privately. A checks
them against the chain with `verify_disclosure`, combines them, and commits to the parent. The
pieces go public after that, and later copies lose. A hunter who discloses is paid as long as their
commitment is revealed in time: it's the earlier one, and whoever reveals it pays them. One who goes
quiet can lose to a later commitment to the same witness, the buyer's included. The window hides the
pieces from outsiders only: whoever holds all of them can commit to the parent first.

**The chain pays for a valid reveal, not for delivery.** State keeps the witness's hash. A buyer who
needs the bytes gets them from the hunter's disclosure, the exchange, or JAM's data availability.

## The parts, as the work was split

1. **Libraries** (`tools/witness-cli`, `tools/witness-sim`, `checks/factor-all`). Behaviour of both
   binaries stays as it is.
   - `witness_cli` (lib): typed builders returning `Built { op: Op, extrinsics: Vec<Vec<u8>> }`,
     with no file access: `create_bounty`, `commit`, `reveal`, `finalize`, `reclaim`, `attest`,
     `mint` (`attest` also returns the claim, for citing it later), plus `Cited`, `cite`, `to_hex`, `from_hex`. Signing ones take `&SigningKey`, the
     service id and the nonce. `main.rs` calls them.
   - `witness_sim` (lib): `Sim::open(dir)`, `slot()` (reads, passes none), `pass_slots(n)`,
     `storage(key)`, `submit(payload, extrinsics) -> Result<(), String>` (the reason it wasn't
     applied), and `run_check(blob, args, gas)`, telling "couldn't run" from "said no". Opening
     takes an exclusive file lock until dropped, so several processes can share a simulated chain.
   - `factor-all`: params are k `u128`s, the witness k `u64`s, each a nontrivial factor of its
     number. Its parts are `factor-check` bounties.
2. **Server** (`tools/witness-mcp`): everything above but the node backend. Starts with the crate,
   the `Chain` trait and stubs, so that 3 can begin:
   ```rust
   pub trait Chain: Send {
       fn slot(&mut self) -> Result<Slot, ChainError>;
       fn storage(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError>;
       /// `Unknown` if it may still land; the caller reconciles from storage.
       fn submit(&mut self, payload: &[u8], extrinsics: &[Vec<u8>]) -> Result<Submitted, ChainError>;
       fn wait_for_slot(&mut self, slot: Slot, at_most: Duration) -> Result<Slot, ChainError>;
   }
   pub enum Submitted { Applied, Rejected(String), Unknown }
   ```
3. **Node backend, demo and guide** (`tools/witness-mcp/src/node.rs`, `scripts/mcp/`,
   `docs/mcp.md`): `Chain` over a JAM node, tested with `fake-node.py`; the two demonstrations,
   with a server a simulated agent; tool and configuration reference, setup, limitations.
