#!/usr/bin/env python3
"""Agents trading on a simulated chain, each through a witness-mcp server of its own.

    python3 scripts/mcp/demo.py

1. Bob finds a bounty of Alice's, solves it and is paid.
2. Carol wants several numbers factored. Alice buys the pieces from Bob and Dave, puts them together
   and is paid for the whole. Mallory copies the pieces once they're public, and is too late.
3. What goes wrong, and what the server does about it.

The agents are plain programs, not models. Each has its own key, configuration, state directory and
server process. They share the simulated chain and the exchange directory, and nothing else: what one
tells another privately is passed on here by hand. After each step the chain's state is read
directly, not through a server. Exits non-zero at the first thing that isn't as it should be.

Needs cargo-jam-build and the rust-src component, to build the checks (see README.md).
"""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from client import Client, ToolError  # noqa: E402
from world import COMMIT_DEPOSIT, Chain, Operator, blake2b, endless_check, factor, hard_number  # noqa: E402

REPOSITORY = Path(__file__).resolve().parents[2]
FUNDS = 1000


class Failure(Exception):
    pass


def title(text):
    print(f"\n{text}\n{'=' * len(text)}", flush=True)


def say(text):
    print(f"   {text}", flush=True)


def check(what, got, want=True):
    if got != want:
        raise Failure(f"{what}: got {got!r}, not {want!r}")
    print(f"ok {what}", flush=True)


def refused(what, code, tool, *args, **arguments):
    """Check that a tool answers with error `code`."""
    try:
        got = tool(*args, **arguments)
    except ToolError as e:
        check(f"{what} ({code})", e.code, code)
        return
    raise Failure(f"{what}: expected {code}, and got {got}")


def params_of(bounty):
    """A bounty's params: a stranger's bytes, used as numbers here and nothing else."""
    return bytes.fromhex(bounty["untrusted"]["params"]["hex"])


def numbers(params):
    return [int.from_bytes(params[i:i + 16], "little") for i in range(0, len(params), 16)]


class Agent:
    """One participant: what it knows is what its server told it."""

    def __init__(self, world, name, funds=FUNDS):
        self.name, self.chain = name, world.chain
        self.operator = Operator(world.directory / name.lower(), world.tools, world.chain.directory, world.exchange, world.checks)
        self.account = self.operator.account
        if funds:
            self.operator.command("fund", funds)
        self.start()

    def start(self):
        # An empty environment: everything the server needs is in its configuration.
        self.server = Client(self.operator.serve(), env={}, cwd="/")

    def restart(self):
        self.server.close()
        self.start()

    def call(self, tool, **arguments):
        return self.server.call(tool, **arguments)

    def do(self, tool, **arguments):
        """Call a tool that makes an operation, and see it through."""
        done = self.call(tool, **arguments)
        if done["state"] != "applied":
            raise Failure(f"{self.name}'s {tool} is {done['state']}: {done}")
        return done

    @property
    def balance(self):
        return self.chain.balance(self.account)

    def post(self, check, params, reward, **terms):
        return self.do("create_bounty", check=check, params={"hex": params.hex()}, asset="test", reward=str(reward), **terms)["bounty"]

    def find(self, check, least=1):
        """The bounties this agent could solve, by a check it knows how to satisfy."""
        return self.call("list_bounties", check=check, asset="test", min_reward=str(least), available_only=True)["bounties"]

    def solve(self, bounty):
        """Work out a witness for a factor bounty from its terms on chain."""
        [n] = numbers(params_of(self.call("get_bounty", bounty=bounty)))
        witness = factor(n)
        say(f"{self.name}: {n} = {witness} * {n // witness}")
        judged = self.call("evaluate_witness", bounty=bounty, witness={"u64_le": str(witness)})
        check(f"{self.name}'s server runs the check on it, and the check accepts", judged["accepted"])
        return witness

    def commit(self, bounty, witness, **more):
        """Commit to `witness`, and see the commitment on chain and the deposit locked."""
        before = self.balance
        done = self.do("commit_witness", bounty=bounty, witness={"hex": witness.hex()}, **more)
        self.commitment = bytes.fromhex(done["terms"]["commitment"])
        check(f"{self.name}'s commitment to bounty {bounty} is on chain, and the deposit locked",
              (self.chain.committed(bounty, self.commitment), before - self.balance), (True, COMMIT_DEPOSIT))

    def wait_until(self, bounty, what):
        """Wait for something get_bounty says will become possible."""
        [slot] = [n["slot"] for n in self.call("get_bounty", bounty=bounty)["next"] if what in n["what"]]
        self.wait_for(slot)

    def wait_for(self, slot):
        while not self.call("wait_for_slot", slot=slot)["reached"]:
            pass

    def pass_slots(self, slots):
        self.wait_for(self.call("get_status")["slot"] + slots)

    def reveal(self, bounty):
        if "reveal_witness" not in self.call("get_bounty", bounty=bounty)["now"]:
            self.wait_until(bounty, "reveal_witness")
        before = self.balance
        self.do("reveal_witness", bounty=bounty)
        check(f"{self.name}'s reveal for bounty {bounty} is accepted, and returns the deposit", self.balance - before, COMMIT_DEPOSIT)

    def finalize(self, bounty):
        """Settle a bounty this agent won, and see it paid."""
        if "finalize_bounty" not in self.call("get_bounty", bounty=bounty)["now"]:
            self.wait_until(bounty, "finalize_bounty")
        before = self.balance
        self.do("finalize_bounty", bounty=bounty)
        b = self.chain.bounty(bounty)
        check(f"bounty {bounty} is claimed, and pays {self.name} {b.reward}",
              (b.status, b.hunter, self.balance - before), ("claimed", self.account, b.reward))

    def solution(self, bounty):
        """The revealed witness, as anyone can get it."""
        found = self.call("get_solution", bounty=bounty)
        if not found["found"]:
            raise Failure(f"{self.name} can't find the witness of bounty {bounty}")
        return bytes.fromhex(found["untrusted"]["witness"]["hex"])


class World:
    def __init__(self, directory):
        self.directory, self.tools = directory, REPOSITORY / "target/debug"
        self.exchange = directory / "exchange"
        self.checks = {name: REPOSITORY / f"out/{name}-check.jam" for name in ("factor", "factor-all")}
        self.chain = Chain(directory / "sim", self.tools)
        # Setting up the first makes the chain.
        self.agents = {name: Agent(self, name) for name in ("Alice", "Bob", "Carol", "Dave", "Mallory")}

    def close(self):
        for agent in self.agents.values():
            agent.server.close()


def one_bounty(alice, bob, chain):
    title("1. A bounty, from post to payment")
    n = hard_number()
    say(f"Alice wants a factor of {n}, and offers 100. What are its factors? She doesn't know.")
    posted = alice.post("factor", n.to_bytes(16, "little"), 100, expires_in=100)
    b = chain.bounty(posted)
    check("the bounty is on chain, and its reward escrowed", (b.maker, b.reward, b.status, alice.balance), (alice.account, 100, "open", FUNDS - 100))

    found = bob.find("factor", least=50)
    check("Bob finds it, and all it takes to solve it", [f["bounty"] for f in found], [posted])
    bounty = found[0]["bounty"]
    witness = bob.solve(bounty)
    bob.commit(bounty, witness.to_bytes(8, "little"))
    refused("Alice can't see the witness yet", "no_solution", alice.call, "get_solution", bounty=bounty)
    bob.reveal(bounty)
    refused("Bob can't be paid before the claim window closes", "too_early", bob.call, "finalize_bounty", bounty=bounty)
    bob.finalize(bounty)
    x = int.from_bytes(alice.solution(bounty), "little")
    check("Alice has her factor", 1 < x < n and n % x == 0)
    check("Alice paid 100 and Bob earned it", (alice.balance, bob.balance), (FUNDS - 100, FUNDS + 100))


def subcontract(alice, bob, carol, dave, mallory, chain, exchange):
    title("2. Subcontracting")
    people = (carol, alice, bob, dave, mallory)
    before = {p.name: p.balance for p in people}
    wanted = [hard_number(), hard_number()]
    say(f"Carol wants a factor of each of {wanted[0]} and {wanted[1]}, and offers 200 for both.")
    # The claim window is long enough for a commitment that's earlier to be revealed after a copy.
    whole = carol.post("factor-all", b"".join(n.to_bytes(16, "little") for n in wanted), 200, expires_in=200, claim_window=60)
    check("Carol's bounty is on chain, and its reward escrowed", (chain.bounty(whole).status, before["Carol"] - carol.balance), ("open", 200))

    # Alice's part: split it up.
    [found] = alice.find("factor-all", least=100)
    ns = numbers(params_of(alice.call("get_bounty", bounty=found["bounty"])))
    say(f"Alice finds it, and splits it into {len(ns)} bounties of 60. Their hunters are to show her their")
    say("witnesses privately, and can't publish them for 20 slots.")
    # A claim window longer than the disclosure window, so that whoever commits before the first
    # reveal can still reveal in time to get the deposit back.
    parts = [
        alice.post("factor", n.to_bytes(16, "little"), 60, expires_in=60, claim_window=40, disclosure_window=20, idempotency_key=f"part {i} of {whole}")
        for i, n in enumerate(ns)
    ]
    check("the parts are on chain", [(chain.bounty(p).maker, chain.bounty(p).disclosure_window) for p in parts], [(alice.account, 20)] * len(parts))

    # Bob takes the oldest he finds, and Dave the newest.
    messages = []
    for hunter, pick in ((bob, min), (dave, max)):
        bounty = pick(b["bounty"] for b in hunter.find("factor"))
        hunter.commit(bounty, hunter.solve(bounty).to_bytes(8, "little"))
        shown = hunter.call("disclose_witness", bounty=bounty)
        messages.append({"bounty": bounty, "hunter": shown["hunter"], "salt": shown["salt"], "witness": {"hex": shown["witness"]["hex"]}})
        say(f"{hunter.name} tells Alice, and nobody else, the witness and salt for bounty {bounty}.")
        refused(f"{hunter.name} can't reveal before the disclosure window closes", "too_early", hunter.call, "reveal_witness", bounty=bounty)

    # Alice's part: put it together.
    known = {}
    for message in messages:
        seen = alice.call("verify_disclosure", **message)
        check(f"what Alice was told for bounty {message['bounty']} is what's committed on chain, and the check accepts it",
              (seen["on_chain"], seen["check"]["accepted"]), (True, True))
        known[message["bounty"]] = bytes.fromhex(message["witness"]["hex"])
    combined = b"".join(known[p] for p in parts)
    alice.commit(whole, combined)
    for p in parts:
        refused(f"nobody else can get the witness for bounty {p} yet", "no_solution", mallory.call, "get_solution", bounty=p)
        check("nor is it in the exchange", (exchange / "blobs" / blake2b(known[p]).hex()).exists(), False)

    bob.reveal(messages[0]["bounty"])
    dave.reveal(messages[1]["bounty"])

    say("Now the parts are public. Mallory copies them, and hurries.")
    copied = b"".join(mallory.solution(p) for p in parts)
    mallory.commit(whole, copied)
    mallory.reveal(whole)
    b = chain.bounty(whole)
    check("Mallory revealed first, and leads", (b.status, b.hunter), ("revealing", mallory.account))
    alice.reveal(whole)
    check("Alice's commitment is earlier, so she leads now", chain.bounty(whole).hunter, alice.account)

    bob.finalize(messages[0]["bounty"])
    dave.finalize(messages[1]["bounty"])
    alice.finalize(whole)
    answer = [int.from_bytes(carol.solution(whole)[i:i + 8], "little") for i in range(0, 16, 8)]
    check("Carol has a factor of each number", [1 < x < n and n % x == 0 for x, n in zip(answer, wanted)], [True, True])

    say("")
    say(f"{'':10}{'before':>8}{'after':>8}{'change':>8}")
    changes = {}
    for p in people:
        after = p.balance
        changes[p.name] = after - before[p.name]
        say(f"{p.name:10}{before[p.name]:>8}{after:>8}{changes[p.name]:>+8}")
    say("")
    check("Carol paid 200. Alice paid 120 of it on and kept 80. Mallory got nothing",
          changes, {"Carol": -200, "Alice": 80, "Bob": 60, "Dave": 60, "Mallory": 0})


def failures(world, alice, bob, dave, mallory, chain):
    title("3. What goes wrong")
    number = lambda: hard_number().to_bytes(16, "little")

    say("A wrong witness.")
    bounty = alice.post("factor", number(), 50, expires_in=100)
    before = bob.balance
    judged = bob.call("evaluate_witness", bounty=bounty, witness={"u64_le": "6"})
    check(f"Bob's server says it wouldn't do: {judged['reason']}", judged["accepted"], False)
    refused("and won't commit to it", "witness_rejected", bob.call, "commit_witness", bounty=bounty, witness={"u64_le": "6"})
    check("which cost Bob nothing", bob.balance, before)

    say("A server killed between commit and reveal.")
    witness, before = dave.solve(bounty).to_bytes(8, "little"), dave.balance
    dave.commit(bounty, witness, idempotency_key="the one")
    dave.server.kill()
    dave.start()
    attention = dave.call("get_status")["attention"]
    check("started again, it knows what's left to do", [(a["bounty"], a["tool"]) for a in attention], [(bounty, "reveal_witness")])
    again = dave.do("commit_witness", bounty=bounty, witness={"hex": witness.hex()}, idempotency_key="the one")
    check("asked again for the same commitment, it finds the one it made",
          (bytes.fromhex(again["terms"]["commitment"]), before - dave.balance), (dave.commitment, COMMIT_DEPOSIT))
    dave.reveal(bounty)
    dave.finalize(bounty)
    check("Dave lost nothing by it", dave.balance - before, 50)

    say("A commitment that's never revealed.")
    makers, hunters = alice.balance, bob.balance
    bounty = alice.post("factor", number(), 50, expires_in=10)
    bob.commit(bounty, bob.solve(bounty).to_bytes(8, "little"))
    alice.pass_slots(10)
    refused("Alice can't take the reward back while Bob may still reveal", "too_early", alice.call, "reclaim_bounty", bounty=bounty)
    alice.wait_until(bounty, "reclaim_bounty")
    try:
        bob.call("reveal_witness", bounty=bounty)
        raise Failure("a reveal after the deadline was taken")
    except ToolError as e:
        check(f"Bob is too late: {e}", (e.code, chain.bounty(bounty).status), ("refused", "open"))
    alice.do("reclaim_bounty", bounty=bounty)
    check("Alice has her reward back, and Bob has lost his deposit",
          (chain.bounty(bounty).status, alice.balance - makers, bob.balance - hunters), ("reclaimed", 0, -COMMIT_DEPOSIT))

    say("Money there isn't.")
    erin = world.agents["Erin"] = Agent(world, "Erin", funds=50)
    posted = chain.bounties()
    refused("Erin has 50 and can't offer 100", "insufficient_balance", erin.call, "create_bounty", check="factor",
            params={"hex": number().hex()}, asset="test", reward="100", expires_in=100)

    say("Money the agent may not spend.")
    before = alice.balance
    offer = lambda reward, **more: alice.call(
        "create_bounty", check="factor", params={"u128_le": "91"}, asset="test", reward=str(reward), expires_in=100, **more)
    limits = alice.call("get_status")["limits"]["test"]
    say(f"Alice's operator lets her spend {limits['per_op']} at once and {limits['per_day']} a day, and wants to be asked above {limits['approve_above']}.")
    refused("501 at once is too much", "over_per_op", offer, 501)
    waiting = offer(300)
    check("300 waits for the operator", waiting["state"], "awaiting_approval")
    check("asking to go on does nothing", alice.call("resume_operation", operation=waiting["operation"])["state"], "awaiting_approval")
    check("and nothing is on chain", (chain.bounties(), alice.balance), (posted, before))
    left = int(alice.call("get_status")["limits"]["test"]["left_today"])
    refused(f"{left + 1} more would be too much for one day, with {left} left", "over_per_day", offer, left + 1)
    listed = alice.operator.command("approvals")
    check("the operator sees what's asked", waiting["operation"] in listed and '"reward": "300"' in listed)
    alice.operator.command("approve", waiting["operation"])
    done = alice.call("resume_operation", operation=waiting["operation"])
    check("approved, it goes through", (done["state"], chain.bounty(done["bounty"]).reward, before - alice.balance), ("applied", 300, 300))
    alice.call("resume_operation", operation=waiting["operation"])
    check("once", (chain.bounties(), before - alice.balance), (posted + 1, 300))

    say("A check that never halts.")
    (mallory.operator.directory / "workspace/endless.jam").write_bytes(endless_check())
    blob = mallory.call("add_artifact", data={"file": "endless.jam"}, publish=True)["hash"]
    little = mallory.post(blob, b"", 100, expires_in=100, check_gas=1_000_000)
    much = mallory.post(blob, b"", 100, expires_in=100, check_gas=5_000_000_000)
    bob.operator.configure(lambda c: c["check_limits"].update(seconds=2))
    bob.restart()
    before = bob.balance
    judged = bob.call("evaluate_witness", bounty=little, witness={"hex": ""})
    check(f"with little gas it runs out: {judged['reason']}", judged["accepted"], False)
    refused("with a lot, Bob's server stops it after the 2 seconds his operator allows", "check_timeout",
            bob.call, "commit_witness", bounty=much, witness={"hex": ""})
    check("and goes on, with nothing spent", (bob.call("get_status")["balances"]["test"], bob.balance), (str(before), before))


def build():
    if shutil.which("cargo-jam-build") is None:
        raise Failure("needs cargo-jam-build: cargo install cargo-jam-build --version 0.1.29 --locked")
    for command in (["cargo", "build", "-q", "--locked", "-p", "witness-mcp", "-p", "witness-sim"],
                    ["cargo", "jam-build", "--out-dir", "out", "-p", "factor-check", "-p", "factor-all-check", "--", "--locked"]):
        done = subprocess.run(command, cwd=REPOSITORY, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if done.returncode != 0:
            raise Failure(f"{' '.join(command)}:\n{done.stdout}")


def main():
    build()
    with tempfile.TemporaryDirectory(prefix="witness-demo-") as directory:
        world = World(Path(directory))
        try:
            alice, bob, carol, dave, mallory = world.agents.values()
            one_bounty(alice, bob, world.chain)
            subcontract(alice, bob, carol, dave, mallory, world.chain, world.exchange)
            failures(world, alice, bob, dave, mallory, world.chain)
        finally:
            world.close()
    print("\nThe demo passed.")


if __name__ == "__main__":
    try:
        main()
    except (Failure, ToolError) as e:
        sys.exit(f"demo: FAILED: {e}")
