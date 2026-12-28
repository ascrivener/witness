#!/usr/bin/env python3
"""Writes the tool reference in docs/mcp.md from what the server itself says its tools take.

    python3 scripts/mcp/reference.py [--check]

With --check it changes nothing, and fails if the reference isn't what it would write. Needs
target/debug/witness-mcp (cargo build -p witness-mcp).
"""

import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from client import Client  # noqa: E402
from world import Operator  # noqa: E402

REPOSITORY = Path(__file__).resolve().parents[2]
GUIDE = REPOSITORY / "docs/mcp.md"
BEGIN = "<!-- Written by scripts/mcp/reference.py, down to the end mark. -->\n"
END = "<!-- The end of what reference.py writes. -->\n"

# Told once, above the tools.
COMMON = ("idempotency_key", "dry_run")


def span(least, most, unit=""):
    """What a schema's bounds allow, in words."""
    if most is None:
        return f"at least {least}{unit}" if least else ""
    return f"{least} to {most}{unit}" if least else f"at most {most}{unit}"


def kind(schema):
    """A schema's type and bounds, in words. Everything a schema can say is here or is an error."""
    said = {"type", "description"}
    is_a = schema["type"]
    if is_a == "object":
        if "maxProperties" in schema:
            return "[bytes](#bytes)"
        fields = ", ".join(
            f"`{name}`{'' if name in schema['required'] else ' (optional)'}: {kind(field)}" for name, field in schema["properties"].items()
        )
        return f"{{ {fields} }}"
    if is_a == "array":
        said |= {"items", "minItems", "maxItems"}
        text = f"list of {span(schema.get('minItems', 0), schema.get('maxItems'))}, each {kind(schema['items'])}"
    elif is_a == "string":
        said |= {"maxLength", "enum"}
        if "enum" in schema:
            text = "one of " + ", ".join(f"`{name}`" for name in schema["enum"])
        else:
            text = " of ".join(filter(None, ["string", span(0, schema.get("maxLength"), " characters")]))
    elif is_a == "integer":
        said |= {"minimum", "maximum"}
        text = ", ".join(filter(None, ["integer", span(schema.get("minimum", 0), schema.get("maximum"))]))
    else:
        text = is_a
    if set(schema) - said:
        raise SystemExit(f"reference: a schema says something this doesn't show: {set(schema) - said}")
    return text


def table(schema, skip=()):
    rows = ["| Argument | Type | |", "|---|---|---|"]
    for name, field in schema["properties"].items():
        if name in skip:
            continue
        needed = " **Required.**" if name in schema.get("required", ()) else ""
        # Which "bytes" already says.
        about = field.get("description", "").removesuffix(". Exactly one of the properties.")
        rows.append(f"| `{name}` | {kind(field)} | {about}.{needed} |")
    return "\n".join(rows) if len(rows) > 2 else "No arguments."


def bytes_schema(tools):
    """The one shape every argument that is bytes has."""
    shapes = []

    def look(schema):
        if schema.get("maxProperties") == 1:
            shape = {**schema, "description": ""}
            if shape not in shapes:
                shapes.append(shape)
        for inner in [*schema.get("properties", {}).values(), *([schema["items"]] if "items" in schema else [])]:
            look(inner)

    for tool in tools.values():
        look(tool["inputSchema"])
    [shape] = shapes
    return shape


def render(tools):
    out = [BEGIN, "### Bytes\n", "Where a tool takes bytes, it takes an object with exactly one of these:\n", table(bytes_schema(tools)) + "\n"]
    groups = {"Read-only tools": [], "Tools that change something": []}
    for tool in tools.values():
        groups["Read-only tools" if tool["annotations"]["readOnlyHint"] else "Tools that change something"].append(tool)
    for title, group in groups.items():
        out.append(f"### {title}\n")
        for tool in group:
            schema, common = tool["inputSchema"], [name for name in COMMON if name in tool["inputSchema"]["properties"]]
            out += [f"#### `{tool['name']}`\n", tool["description"] + "\n", table(schema, common) + "\n"]
            if common:
                out.append(f"Also {' and '.join(f'`{name}`' for name in common)}.\n")
    return "\n".join(out) + "\n" + END


def main():
    with tempfile.TemporaryDirectory(prefix="witness-reference-") as directory:
        agent = Path(directory) / "agent"
        operator = Operator(agent, REPOSITORY / "target/debug", agent / "sim", agent / "exchange", {})
        with Client(operator.serve()) as server:
            written = render(server.tools())
    guide = GUIDE.read_text()
    before, rest = guide.split(BEGIN)
    new = before + written + rest.split(END)[1]
    if sys.argv[1:] == ["--check"]:
        if new != guide:
            sys.exit("reference: docs/mcp.md isn't what the server's tools say: run scripts/mcp/reference.py")
    elif sys.argv[1:]:
        sys.exit(__doc__.strip())
    else:
        GUIDE.write_text(new)


if __name__ == "__main__":
    main()
