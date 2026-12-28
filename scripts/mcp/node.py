#!/usr/bin/env python3
"""What witness-mcp asks a JAM node, answered as JSON.

    node.py info SERVICE [GENESIS]
    node.py storage SERVICE KEY

Both read the finalized block, unlike jam-storage.py, which reads the best one: a reorganization
can still undo what the best block says, and an agent that reveals its witness on a commitment that
is then undone has shown it to anyone who commits next.

`info` prints {"slot", "code_hash": SERVICE's code hash or null, "genesis"}. GENESIS is the header
hash the operator pinned (hex). No RPC gives a chain's genesis (JIP-2), so this asks the node about
the pinned one, and `genesis` is

    "known"      the node has the block, and it's the first of its chain
    "not first"  the node has the block, but it has a parent
    "unknown"    the node doesn't have it, or can't say

or null without GENESIS. Only "known" is a match.

`storage` prints {"slot", "value": SERVICE's value at KEY (hex), or null}.

The node is at $JAM_RPC, as for jam-storage.py. Exits non-zero if it didn't answer.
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


def info(rpc, service, pinned=None):
    final = rpc.call("finalizedBlock")
    data = rpc.call("serviceData", final["header_hash"], service)
    return {
        "slot": final["slot"],
        "code_hash": unb64(data)[1:33].hex() if data else None,  # after the version byte
        "genesis": genesis(rpc, pinned) if pinned else None,
    }


def storage(rpc, service, key):
    final = rpc.call("finalizedBlock")
    value = rpc.call("serviceValue", final["header_hash"], service, b64(key))
    return {"slot": final["slot"], "value": None if value is None else unb64(value).hex()}


if __name__ == "__main__":
    command, *args = sys.argv[1:] or [""]
    if (command, len(args)) not in (("info", 1), ("info", 2), ("storage", 2)):
        sys.exit(__doc__)
    print(json.dumps({"info": info, "storage": storage}[command](
        Rpc(url()), int(args[0]), *(bytes.fromhex(a.removeprefix("0x")) for a in args[1:]))))
