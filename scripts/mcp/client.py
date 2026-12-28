"""A small MCP client over stdio, for driving a server from a script. Standard library only.

    with Client(["witness-mcp", "serve", "--config", "alice/config.json"]) as server:
        print(server.call("get_status")["slot"])

MCP over stdio is JSON-RPC 2.0, one message a line: the client starts the server as a child
process, does the `initialize` handshake, and calls tools. This does only that. It has one request
in flight at a time, and gives up on a server that doesn't answer in time.
"""

import collections
import json
import queue
import subprocess
import threading

PROTOCOL = "2025-06-18"


class ServerGone(Exception):
    """The server exited, or didn't answer in time."""


class ProtocolError(Exception):
    """The server answered with a JSON-RPC error, or with something that isn't MCP."""

    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


class ToolError(Exception):
    """A tool answered with `isError`. `code` is what a caller should act on."""

    def __init__(self, tool, body):
        self.tool = tool
        self.body = body
        self.code = body.get("error", "unknown")
        self.retryable = bool(body.get("retryable"))
        super().__init__(f"{tool}: {self.code}: {body.get('message', '')}")


class Client:
    def __init__(self, command, env=None, cwd=None, timeout=60, name="witness-demo"):
        self.timeout = timeout
        self.last_id = 0
        # The end of the server's log, to show when it dies.
        self.log = collections.deque(maxlen=50)
        self.process = subprocess.Popen(
            command, env=env, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        self.replies = queue.Queue()
        # Both pipes are read all the time, so a server that writes a lot never blocks on one.
        self.readers = [
            threading.Thread(target=self._read_stdout, daemon=True),
            threading.Thread(target=self._read_stderr, daemon=True),
        ]
        for reader in self.readers:
            reader.start()
        try:
            self.server = self.request(
                "initialize",
                {"protocolVersion": PROTOCOL, "capabilities": {}, "clientInfo": {"name": name, "version": "1"}},
            )
            self.notify("notifications/initialized")
        except Exception:
            self.kill()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _read_stdout(self):
        for line in self.process.stdout:
            self.replies.put(line)
        self.replies.put(None)

    def _read_stderr(self):
        for line in self.process.stderr:
            self.log.append(line.decode(errors="replace").rstrip())

    def _gone(self, what):
        return ServerGone("\n".join([what, *self.log]))

    def _send(self, message):
        try:
            self.process.stdin.write(json.dumps(message).encode() + b"\n")
            self.process.stdin.flush()
        except (BrokenPipeError, ValueError):
            raise self._gone("the server has exited") from None

    def notify(self, method, params=None):
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def request(self, method, params=None, timeout=None):
        self.last_id += 1
        self._send({"jsonrpc": "2.0", "id": self.last_id, "method": method, "params": params or {}})
        while True:
            try:
                line = self.replies.get(timeout=timeout or self.timeout)
            except queue.Empty:
                raise self._gone(f"no answer to {method} in {timeout or self.timeout} s") from None
            if line is None:
                self.replies.put(None)  # for the next request
                raise self._gone(f"the server exited during {method}")
            try:
                reply = json.loads(line)
            except ValueError:
                raise ProtocolError(f"not JSON on the server's stdout: {line[:200]!r}") from None
            if reply.get("id") != self.last_id or "method" in reply:
                continue  # a notification, or the answer to a request that timed out
            if "error" in reply:
                raise ProtocolError(f"{method}: {reply['error'].get('message')}", reply["error"].get("code"))
            return reply["result"]

    def tools(self):
        """The server's tools, by name."""
        tools, cursor = {}, None
        while True:
            page = self.request("tools/list", {"cursor": cursor} if cursor else {})
            tools.update((tool["name"], tool) for tool in page["tools"])
            cursor = page.get("nextCursor")
            if not cursor:
                return tools

    def call(self, tool, timeout=None, **arguments):
        """Call `tool` and return its result, or raise ToolError. Arguments that are None are left out."""
        arguments = {k: v for k, v in arguments.items() if v is not None}
        result = self.request("tools/call", {"name": tool, "arguments": arguments}, timeout)
        text = "".join(c["text"] for c in result.get("content", []) if c.get("type") == "text")
        body = result.get("structuredContent")
        if body is None:
            try:
                body = json.loads(text)
            except ValueError:
                body = {"error": "unknown", "message": text}
                if not result.get("isError"):
                    raise ProtocolError(f"{tool}: the result isn't JSON: {text[:200]!r}") from None
        if result.get("isError"):
            raise ToolError(tool, body)
        return body

    def kill(self):
        """Stop the server at once, as a crash or a power cut would."""
        self.process.kill()
        self._reap()

    def close(self):
        """Close the server's stdin, which tells it to exit, and wait for it."""
        try:
            self.process.stdin.close()
        except BrokenPipeError:
            pass
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
        self._reap()

    def _reap(self):
        self.process.wait()
        for reader in self.readers:
            reader.join(timeout=5)
        for pipe in (self.process.stdin, self.process.stdout, self.process.stderr):
            try:
                pipe.close()
            except BrokenPipeError:
                pass
