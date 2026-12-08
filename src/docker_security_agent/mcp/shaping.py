"""Result shaping: make tool results compact and readable for the LLM, losslessly.

Real numbers from docker-mcp-server against a 20-container host:
``container_list`` returns the *full* inspect document of every container,
about 158 KB of JSON. Sending that to a local model would blow its context
window.

So, **for agent calls only**, results pass through ``shape_result``. The rule
(harness h2) is: reorganise, never summarise. Nothing that carries security
meaning is dropped or reworded; the full result is stored anyway
(mcp/evidence.py) and the agent can fetch it back by reference.

* ``*_inspect`` documents become one ``Path: value`` line per leaf field,
  using Docker's own field paths (``HostConfig.CapAdd: [NET_ADMIN, NET_RAW]``),
  so the agent's evidence names the exact Docker field it read. Only the
  internal identifiers in ``INSPECT_NOISE`` are removed.
* list tools stay a one-line-per-resource summary (the agent calls
  ``*_inspect`` for details), rendered as one JSON object per line.
* anything still too long is cut at a line boundary with a marker that names
  the stored reference, never in the middle of an entry.

The application's own collector (inventory/collector.py) does NOT use shaping:
it needs the complete documents for the deterministic rules.
"""

from __future__ import annotations

import json
from typing import Any

from docker_security_agent.inventory.baseline import AUDIT_RESOURCE_PREFIX

# Recorded in run manifests: bump when the shaped form changes.
SHAPING_VERSION = "s2"

# Fields removed from inspect documents before the model sees them. The test is
# "is this noise to any security analyst looking at a container?", never "is
# this one of the fields the rules check?". Only internal identifiers pass that test; paths,
# timestamps, MAC addresses and both port views are kept. ``*`` matches one key.
INSPECT_NOISE: dict[str, str] = {
    "NetworkSettings.SandboxID": "Docker's internal ID of the network sandbox",
    "NetworkSettings.SandboxKey": "host path of the sandbox's network namespace handle",
    "NetworkSettings.Networks.*.EndpointID": "internal endpoint ID; the network is named by key",
    "NetworkSettings.Networks.*.NetworkID": "internal network ID; the network is named by key",
}
_NOISE_PATTERNS = [p.split(".") for p in INSPECT_NOISE]

_INSPECT_TOOLS = {"container_inspect", "image_inspect", "network_inspect", "volume_inspect"}


def _short_id(value: str) -> str:
    return value.removeprefix("sha256:")[:12]


# ---------------------------------------------------------------------------
# Inspect documents -> "Path: value" lines
# ---------------------------------------------------------------------------


def _is_noise(segments: list[str]) -> bool:
    return any(
        len(p) == len(segments) and all(a in ("*", b) for a, b in zip(p, segments, strict=True))
        for p in _NOISE_PATTERNS
    )


def _scalar(value: Any, *, in_list: bool = False) -> str:
    """Render a scalar so that its type and value can be read back unambiguously."""
    if isinstance(value, str):
        quote = (
            value == ""
            or value != value.strip()
            or any(c in value for c in "\n\r\t")
            or (in_list and any(c in value for c in ",[]"))
        )
        if not quote:
            try:  # "true", "42", "null"... would read as another type
                json.loads(value)
                quote = True
            except ValueError:
                pass
        return json.dumps(value) if quote else value
    return json.dumps(value)


def _flatten(node: Any, segments: list[str], out: list[tuple[str, str]]) -> None:
    if isinstance(node, dict):
        if not node:
            out.append((".".join(segments), "{}"))
        for key, value in node.items():
            child = [*segments, str(key)]
            if not _is_noise(child):
                _flatten(value, child, out)
    elif isinstance(node, list):
        if all(not isinstance(v, dict | list) for v in node):
            items = ", ".join(_scalar(v, in_list=True) for v in node)
            out.append((".".join(segments), f"[{items}]"))
            return
        for i, value in enumerate(node):
            indexed = [*segments[:-1], f"{segments[-1]}[{i}]"] if segments else [f"[{i}]"]
            _flatten(value, indexed, out)
    else:
        out.append((".".join(segments), _scalar(node)))


def inspect_lines(doc: dict[str, Any]) -> list[str]:
    """Every leaf of an inspect document as ``Path: value`` (minus ``INSPECT_NOISE``)."""
    pairs: list[tuple[str, str]] = []
    _flatten(doc, [], pairs)
    return [f"{path}: {value}" for path, value in pairs]


# ---------------------------------------------------------------------------
# List summaries
# ---------------------------------------------------------------------------


def _container_summary(item: dict[str, Any]) -> dict[str, Any]:
    """Compact one container (works for full inspect docs and sparse list entries)."""
    if "Names" in item:  # sparse /containers/json entry
        name = (item.get("Names") or ["?"])[0].lstrip("/")
        ports = [
            f"{p.get('IP', '')}:{p.get('PublicPort')}->{p.get('PrivatePort')}/{p.get('Type')}"
            for p in item.get("Ports") or []
            if p.get("PublicPort")
        ]
        networks = list(((item.get("NetworkSettings") or {}).get("Networks") or {}).keys())
        return {
            "id": _short_id(item.get("Id", "")),
            "name": name,
            "image": item.get("Image"),
            "state": item.get("State"),
            "published_ports": ports,
            "networks": networks,
        }
    # Full inspect document.
    host_cfg = item.get("HostConfig") or {}
    ports = []
    for cport, bindings in (host_cfg.get("PortBindings") or {}).items():
        for b in bindings or []:
            ports.append(f"{b.get('HostIp') or '0.0.0.0'}:{b.get('HostPort')}->{cport}")
    return {
        "id": _short_id(item.get("Id", "")),
        "name": (item.get("Name") or "").lstrip("/"),
        "image": (item.get("Config") or {}).get("Image"),
        "state": (item.get("State") or {}).get("Status"),
        "published_ports": ports,
        "networks": list(((item.get("NetworkSettings") or {}).get("Networks") or {}).keys()),
    }


def _image_summary(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": _short_id(item.get("Id", "")),
        "tags": item.get("RepoTags") or [],
        "created": item.get("Created"),
        "size_mb": round((item.get("Size") or 0) / 1_000_000, 1),
    }


def _network_summary(item: dict[str, Any]) -> dict[str, Any]:
    subnets = [c.get("Subnet") for c in ((item.get("IPAM") or {}).get("Config") or [])]
    return {
        "name": item.get("Name"),
        "id": _short_id(item.get("Id", "")),
        "driver": item.get("Driver"),
        "internal": item.get("Internal"),
        "subnets": [s for s in subnets if s],
    }


def _volume_summary(item: dict[str, Any]) -> dict[str, Any]:
    return {"name": item.get("Name"), "driver": item.get("Driver")}


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------


def _is_audit_container(item: dict[str, Any]) -> bool:
    """The agent's own container (docker-audit-agent-*), in either list format.

    A sparse ``container_list`` entry has ``Names`` (a list); a full one
    (``sparse: false``) is an inspect document with ``Name`` (one string).
    Checking only ``Names`` let the agent see, inspect and report its own
    container, including its API key (run run-20261208-163956-a73c).
    """
    names = list(item.get("Names") or [])
    if isinstance(item.get("Name"), str):
        names.append(item["Name"])
    return any(n.lstrip("/").startswith(AUDIT_RESOURCE_PREFIX) for n in names)


def shape_result(tool: str, items: list[Any]) -> Any:
    """Return an LLM-friendly version of a tool result (list of parsed JSON items)."""
    dicts = [i for i in items if isinstance(i, dict)]
    if tool == "container_list":
        # The agent's own container (docker-audit-agent-*) is left out, so the agent
        # never sees or reports the assessment tooling (prompt v10).
        return [_container_summary(i) for i in dicts if not _is_audit_container(i)]
    if tool == "image_list":
        return [_image_summary(i) for i in dicts]
    if tool == "network_list":
        return [_network_summary(i) for i in dicts]
    if tool == "volume_list":
        return [_volume_summary(i) for i in dicts]
    if tool in _INSPECT_TOOLS and dicts:
        return "\n".join(line for d in dicts for line in inspect_lines(d))
    # Single item -> unwrap; otherwise return the list unchanged.
    return items[0] if len(items) == 1 else items


def to_text(value: Any, max_chars: int, *, ref: str | None = None) -> str:
    """Serialise for the model and enforce the size cap at a line boundary.

    Lists become one compact JSON object per line, so a cut never splits an
    entry. With ``ref`` (the stored full result) the marker tells the agent
    how to fetch the rest instead of repeating the call.
    """
    if isinstance(value, str):
        text = value
    elif isinstance(value, list):
        text = "\n".join(json.dumps(v, separators=(",", ":")) for v in value)
    else:
        text = json.dumps(value, separators=(",", ":"))
    if len(text) <= max_chars:
        return text
    cut = text.rfind("\n", 0, max_chars + 1)
    if cut <= 0:  # a single line longer than the cap
        cut = max_chars
    rest = text[cut:].lstrip("\n")
    how = (
        f'The complete result is stored as {ref}: call evidence_get("{ref}", select=...) '
        "for the part you need instead of repeating this call."
        if ref
        else "Narrow the request, e.g. inspect a single resource."
    )
    return (
        text[:cut]
        + f"\n...[TRUNCATED: {len(rest)} more characters ({rest.count(chr(10)) + 1} lines) "
        f"omitted. {how}]"
    )
