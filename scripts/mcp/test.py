#!/usr/bin/env python3
"""Tests of these scripts' own parts, without a chain: python3 scripts/mcp/test.py"""

import os
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import client  # noqa: E402
import node  # noqa: E402
import world  # noqa: E402

GENESIS = bytes([9]) * 32


class Node:
    """An RPC connection whose node knows the blocks in `parents`, and answers as told."""

    def __init__(self, parents, lost=()):
        self.parents, self.lost = parents, lost

    def call(self, method, *params):
        if method in self.lost:
            sys.exit("jamrpc: RPC connection closed")
        if method in ("finalizedBlock", "bestBlock"):
            return {"header_hash": method, "slot": {"finalizedBlock": 5, "bestBlock": 8}[method]}
        if method == "serviceValue":
            return node.b64(params[0].encode()) if params[2] == node.b64(b"key") else None
        if method == "serviceData":
            return node.b64(bytes([0]) + bytes([3]) * 32 + bytes(9)) if params[1] == 1 else None
        block = node.unb64(params[0])
        if block not in self.parents:
            sys.exit(f"jamrpc: {method}: {{'code': 1, 'message': 'Block unavailable'}}")
        if method == "stateRoot":
            return node.b64(bytes(32))
        parent = self.parents[block]
        if parent == "error":
            sys.exit(f"jamrpc: parent: {{'code': 1, 'message': 'Block unavailable'}}")
        return None if parent is None else {"header_hash": node.b64(parent), "slot": 0}


class NodeTests(unittest.TestCase):
    def test_genesis(self):
        for parent in (None, bytes(32), "error"):
            self.assertEqual(node.genesis(Node({GENESIS: parent}), GENESIS), "known")
        self.assertEqual(node.genesis(Node({GENESIS: bytes([1]) * 32}), GENESIS), "not first")
        self.assertEqual(node.genesis(Node({}), GENESIS), "unknown")

    def test_a_lost_connection_is_no_answer(self):
        for method in ("stateRoot", "parent"):
            with self.assertRaises(SystemExit):
                node.genesis(Node({GENESIS: None}, lost=[method]), GENESIS)

    def test_reads_the_finalized_block(self):
        chain = Node({GENESIS: None})
        self.assertEqual(node.storage(chain, 1, b"key"), {"slot": 5, "value": b"finalizedBlock".hex()})
        self.assertEqual(node.storage(chain, 1, b"none"), {"slot": 5, "value": None})
        self.assertEqual(node.info(chain, 1, GENESIS), {"slot": 5, "code_hash": "03" * 32, "genesis": "known"})
        self.assertEqual(node.info(chain, 2), {"slot": 5, "code_hash": None, "genesis": None})


# A server that does what the tool's name says.
SERVER = """
import json, sys, time
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    reply = {"jsonrpc": "2.0", "id": m["id"], "result": {}}
    if m["method"] == "tools/list":
        page = m["params"].get("cursor")
        reply["result"] = {"tools": [{"name": "b"}]} if page else {"tools": [{"name": "a"}], "nextCursor": "2"}
    elif m["method"] == "tools/call":
        name = m["params"]["name"]
        if name == "exit":
            sys.exit("said why")
        if name == "sleep":
            time.sleep(0.5)
        print(json.dumps({"jsonrpc": "2.0", "method": "notifications/message"}))
        error = name == "fail"
        body = {"error": "no", "message": "why", "retryable": True} if error else m["params"]["arguments"]
        reply["result"] = {"content": [{"type": "text", "text": json.dumps(body)}], "isError": error}
    elif m["method"] != "initialize":
        reply = {"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32601, "message": "no such method"}}
    print(json.dumps(reply), flush=True)
"""


class ClientTests(unittest.TestCase):
    def test_client(self):
        with client.Client([sys.executable, "-c", SERVER]) as server:
            self.assertEqual(list(server.tools()), ["a", "b"])
            self.assertEqual(server.call("echo", x="é\n", y=None), {"x": "é\n"})
            with self.assertRaises(client.ToolError) as e:
                server.call("fail")
            self.assertEqual((e.exception.code, e.exception.retryable), ("no", True))
            with self.assertRaises(client.ProtocolError) as e:
                server.request("nope")
            self.assertEqual(e.exception.code, -32601)
            with self.assertRaises(client.ServerGone):
                server.call("sleep", timeout=0.1)
            self.assertEqual(server.call("echo", x=2), {"x": 2}, "the late answer isn't taken for this one")
            for _ in range(2):
                with self.assertRaisesRegex(client.ServerGone, "said why|has exited"):
                    server.call("exit")


class WorldTests(unittest.TestCase):
    def test_factor(self):
        for n in (4, 9, 15, 49, 2**61 - 1 << 1, 4294967291 * (2**61 - 1), world.hard_number()):
            d = world.factor(n)
            self.assertTrue(1 < d < n and n % d == 0, n)

    def test_is_prime(self):
        self.assertEqual([n for n in range(60) if world.is_prime(n)],
                         [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59])
        self.assertTrue(world.is_prime(2**61 - 1))
        self.assertFalse(world.is_prime(3215031751))  # passes for the bases 2, 3, 5 and 7

    def test_length(self):
        for data, n in (("00", 0), ("10", 16), ("7f", 127), ("8080", 128), ("bfff", 16383), ("c00040", 16384),
                        ("ff" + "00" * 7 + "80", 1 << 63)):
            r = world.Reader(bytes.fromhex(data))
            self.assertEqual((r.length(), r.data), (n, b""))


if __name__ == "__main__":
    unittest.main()
