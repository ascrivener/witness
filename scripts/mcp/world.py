"""What the demo needs around its agents: the simulated chain, an operator who sets each agent up,
and the mathematics to factor with. Standard library only.

The chain's state is read here straight from witness-sim and decoded by hand, not through any
agent's server, so the demo checks the servers against something other than what they say.
"""

import collections
import hashlib
import json
import math
import os
import random
import secrets
import subprocess
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]
SERVICE = 1
TEST_ASSET = (2**32 - 1).to_bytes(4, "little") + bytes(4)
COMMIT_DEPOSIT = 10


def blake2b(data):
    return hashlib.blake2b(data, digest_size=32).digest()


Bounty = collections.namedtuple("Bounty", "maker check_hash params reward expiry disclosure_window status hunter")


class Reader:
    """Reads an encoding, as jam-codec writes it, from the front."""

    def __init__(self, data):
        self.data = data

    def take(self, n):
        if len(self.data) < n:
            raise ValueError("the encoding is cut short")
        head, self.data = self.data[:n], self.data[n:]
        return head

    def number(self, n):
        return int.from_bytes(self.take(n), "little")

    def length(self):
        """JAM's natural number: the leading ones of the first byte say how many bytes follow."""
        first, more = self.number(1), 0
        while more < 8 and first & (0x80 >> more):
            more += 1
        return self.number(more) + ((first & (0x7F >> more)) << (8 * more))


def decode_bounty(data):
    r = Reader(data)
    maker, check_hash, _check_len = r.take(32), r.take(32), r.number(4)
    params = r.take(r.length())
    for _ in range(r.length()):  # blobs: a hash or attestation id, and a length or entry
        r.take(1 + 32 + 4)
    r.take(8)  # asset
    reward, _check_gas, expiry = r.number(16), r.number(8), r.number(4)
    _claim_window, disclosure_window, _bind_claim = r.number(4), r.number(4), r.number(1)
    status = ["open", "revealing", "claimed", "reclaimed"][r.number(1)]
    hunter = None
    if status == "revealing":
        r.take(4)  # window_end
    if status in ("revealing", "claimed"):
        r.take(4 + 32)  # the slot and hash of the commitment
        hunter = r.take(32)
    return Bounty(maker, check_hash, params, reward, expiry, disclosure_window, status, hunter)


class Chain:
    """The simulated chain, as someone with a node of their own would see it."""

    def __init__(self, directory, tools):
        self.directory, self.tools = directory, tools
        self.run("witness-sim", "create-service", REPOSITORY / "out/witness-service.jam", "0")
        self.item(self.run("witness", "propose", "--service", SERVICE, "--nonce", 0, "--fee-asset", "test",
                           "--commit-deposit", COMMIT_DEPOSIT, "--attest-deposit", 10))

    def run(self, tool, *args):
        env = {**os.environ, "WITNESS_SIM_DIR": str(self.directory)}
        done = subprocess.run([self.tools / tool, *map(str, args)], env=env, cwd=REPOSITORY, capture_output=True, text=True)
        if done.returncode != 0:
            raise RuntimeError(f"{tool} {args[0]}: {done.stderr.strip()}")
        return done.stdout.strip()

    def item(self, payload):
        self.run("witness-sim", "item", SERVICE, payload)

    def storage(self, key):
        try:
            return bytes.fromhex(self.run("witness-sim", "inspect", "storage", "--raw", SERVICE, "0x" + key.hex())[2:])
        except RuntimeError as e:
            if "no such key" in str(e):
                return None
            raise

    def mint(self, account, amount):
        self.item((bytes([0]) + account + amount.to_bytes(16, "little")).hex())

    def balance(self, account):
        return int.from_bytes(self.storage(bytes([5]) + account + TEST_ASSET) or b"", "little")

    def bounty(self, number):
        data = self.storage(bytes([1]) + number.to_bytes(8, "little"))
        return decode_bounty(data) if data else None

    def committed(self, number, commitment):
        return self.storage(bytes([2]) + number.to_bytes(8, "little") + commitment) is not None

    def bounties(self):
        return int.from_bytes(self.storage(bytes([3])) or b"", "little")


ALLOW = ["create_bounty", "commit_witness", "reveal_witness", "finalize_bounty", "reclaim_bounty",
         "create_attestation", "disclose_witness"]


def set_up(directory, chain, exchange, checks, limits=None, seconds=60):
    """Do what an operator does for a new agent: make its key and write its configuration."""
    directory.mkdir()
    for name in ("workspace", "approvals"):
        (directory / name).mkdir()
    descriptor = os.open(directory / "key", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as key:
        key.write(secrets.token_hex(32) + "\n")
    config = {
        "mode": "sim",
        "sim_dir": str(chain.directory),
        "service": SERVICE,
        "key_file": "key",
        "state_dir": "state",
        "workspace": "workspace",
        "exchange": str(exchange),
        "approvals_dir": "approvals",
        "checks": checks,
        "policy": {
            "allow": ALLOW,
            "limits": {"test": limits or {"per_op": "1000", "per_day": "2000", "approve_above": "1000"}},
        },
        "check_limits": {"gas": 5_000_000_000, "seconds": seconds, "memory_mb": 1024},
    }
    path = directory / "config.json"
    path.write_text(json.dumps(config, indent=2) + "\n")
    return path


def endless_check():
    """A check that never halts: a program whose one instruction jumps to itself (Gray Paper,
    appendix A), with no metadata, data or jump table, and a page of stack."""
    code = bytes([0, 0, 2, 40, 0, 0b01])
    return bytes([0]) + bytes(3 + 3 + 2) + (4096).to_bytes(3, "little") + len(code).to_bytes(4, "little") + code


def is_prime(n):
    """Miller-Rabin, exact below 3 * 10^24 with these bases."""
    bases = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41)
    if n < 2 or any(n % p == 0 for p in bases):
        return n in bases
    d, twos = n - 1, 0
    while d % 2 == 0:
        d, twos = d // 2, twos + 1
    for a in bases:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(twos - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits):
    while True:
        n = secrets.randbits(bits) | 1 << (bits - 1) | 1
        if is_prime(n):
            return n


def hard_number():
    """A product of two random primes, one small enough to find in a moment. The factors are
    forgotten here: only the product goes any further."""
    return random_prime(34) * random_prime(60)


def factor(n):
    """A nontrivial factor of composite `n`, by Pollard's rho."""
    if n % 2 == 0:
        return 2
    while True:
        c, x = random.randrange(1, n), random.randrange(n)
        y, g = x, 1
        while g == 1:
            product, start = 1, (x, y)
            for _ in range(128):
                x = (x * x + c) % n
                y = (y * y + c) % n
                y = (y * y + c) % n
                product = product * abs(x - y) % n
            g = math.gcd(product, n)
        if g == n:  # both factors came up in one batch: go through it again, step by step
            (x, y), g = start, 1
            while g == 1:
                x = (x * x + c) % n
                y = (y * y + c) % n
                y = (y * y + c) % n
                g = math.gcd(abs(x - y), n)
        if g != n:
            return min(g, n // g)
