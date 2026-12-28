#!/usr/bin/env python3
"""What witness-mcp needs to know about a JAM node before it trusts it with an op, as JSON.

    node-info.py SERVICE [GENESIS]

Prints {"slot": the best block's slot, "code_hash": SERVICE's code hash or null, "genesis": ...}.
GENESIS is the header hash the operator pinned (hex). No RPC gives a chain's genesis (JIP-2), so this
asks the node about the pinned one, and `genesis` is

    "known"      the node has the block, and it's the first of its chain
    "not first"  the node has the block, but it has a parent
    "unknown"    the node doesn't have it, or can't say

or null without GENESIS. Only "known" is a match. The node is at $JAM_RPC, as for jam-storage.py.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from jamrpc import Rpc, b64, unb64, url  # noqa: E402


def ask(rpc, method, *params):
    """The result, and whether there was one: jamrpc exits on an RPC error, such as a block the
    node doesn't have. A lost connection isn't an answer, and ends this script."""
    try:
        return rpc.call(method, *params), True
    except SystemExit as e:
        if not str(e.code).startswith(f"jamrpc: {method}: "):
            raise
        return None, False


def genesis(rpc, pinned):
    root, known = ask(rpc, "stateRoot", b64(pinned))
    if not known or root is None:
        return "unknown"
    # JIP-2 doesn't say what the first block's parent is. No answer, null, and the zero hash its
    # header holds all mean there isn't one.
    parent, _ = ask(rpc, "parent", b64(pinned))
    if parent is not None and any(unb64(parent["header_hash"])):
        return "not first"
    return "known"


def main(service, pinned=None):
    rpc = Rpc(url())
    best = rpc.call("bestBlock")
    data = rpc.call("serviceData", best["header_hash"], int(service))
    print(json.dumps({
        "slot": best["slot"],
        "code_hash": unb64(data)[1:33].hex() if data else None,  # after the version byte
        "genesis": genesis(rpc, bytes.fromhex(pinned.removeprefix("0x"))) if pinned else None,
    }))


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    main(*sys.argv[1:])
