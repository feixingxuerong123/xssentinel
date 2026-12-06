# -*- coding: utf-8 -*-
"""L10 Electron desktop-client XSS surface audit (Phase 422).

Every other layer in this project takes an HTTP response or a rendered
document as its input.  An Electron client offers neither: its attack
surface is a *local application package* -- an ``.asar`` archive or an
unpacked ``resources/app`` directory -- and the question is not "did my
payload come back" but "**can a renderer this app creates reach Node, and
can untrusted content get into that renderer**".

That is a different modality, so this is a separate module rather than
another entry in ``layers/``: it shares the ``Finding`` contract and the
coverage registry, nothing else.

What is detected
----------------
``webPreferences`` flags that turn a renderer into a Node-capable context.
A renderer with ``nodeIntegration`` can call ``require()``; one without
``contextIsolation`` shares its JS world with the preload script.  Either
one alone is a real escalation primitive; together they mean any HTML
injection in that renderer is immediately RCE.

    nodeIntegration: true              -> require() reachable from page JS
    nodeIntegrationInSubFrames: true   -> ... and from every <iframe>
    nodeIntegrationInWorker: true      -> ... and from workers
    contextIsolation: false            -> preload and page share one world
    sandbox: false                     -> renderer process is unsandboxed
    webSecurity: false                 -> same-origin policy is off
    webviewTag: true                   -> <webview> can host arbitrary origins

Minified sources are the normal case
------------------------------------
Shipped Electron bundles are minified, and a minifier rewrites the
boolean literals: ``true`` becomes ``!0`` and ``false`` becomes ``!1``.
Measured on three real applications on this host (2026-12-07), a matcher
that only accepts ``true``/``false`` reports **zero** hits on all of them
while the same files contain dozens of real settings.  The value parser
below accepts both spellings for exactly that reason, and
``tests/test_phase422_electron_audit.py`` pins it with a mutation: drop
the ``!0``/``!1`` handling and the minified fixtures must go quiet.

What is NOT claimed
-------------------
This is a **configuration audit**, not an exploit.  A dangerous
``webPreferences`` says the renderer *can* escalate; it does not prove
attacker-controlled bytes reach that renderer.  So every finding is
``evidence_class="static-config"`` and the severity is a function of how
much the flag combination grants -- never "confirmed XSS".  Proving
reachability needs the app's own deep-link / IPC / protocol-handler
surface, which is the next layer's job.

This layer reads files.  It never launches the application, never
executes extracted code, and never writes outside the paths it is given.
"""
from __future__ import annotations

import io
import json
import os
import re
import struct
from dataclasses import dataclass, field
from typing import Iterator

# ---------------------------------------------------------------------------
# asar container
# ---------------------------------------------------------------------------

#: asar = four uint32s, then the JSON header, then file contents at
#: ``preamble + json_size + offset``.  Measured against a real archive
#: (bilibili 5.12.3): the fields are ``[4, json+8, json+4, json]`` --
#: only the last one is the JSON length, and it is the only one this
#: module needs.
_ASAR_PREAMBLE = 16


class AsarError(Exception):
    """The file is not an asar archive this module can read."""


@dataclass(frozen=True)
class AsarEntry:
    """One file inside an archive.  ``offset`` is relative to the data base."""

    path: str
    offset: int
    size: int


def read_asar_index(path: str) -> tuple[list[AsarEntry], int]:
    """Return ``(entries, data_base)`` for an ``.asar`` file.

    Only the JSON header is parsed; file bodies are read lazily by
    :func:`iter_asar_sources` so a 200 MB archive costs one small read.
    """
    with open(path, "rb") as fh:
        preamble = fh.read(_ASAR_PREAMBLE)
        if len(preamble) < _ASAR_PREAMBLE:
            raise AsarError("file too short to be an asar archive")
        # Bytes 12..16 hold the JSON length; the two uint32s before it are
        # pickle framing whose values we do not need but must skip.
        (json_size,) = struct.unpack("<I", preamble[12:16])
        if json_size <= 0 or json_size > 256 * 1024 * 1024:
            raise AsarError(f"implausible asar header size: {json_size}")
        fh.seek(_ASAR_PREAMBLE)
        try:
            header = json.loads(fh.read(json_size).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AsarError(f"asar header is not JSON: {exc}") from exc

    entries: list[AsarEntry] = []

    def walk(node: dict, prefix: str) -> None:
        for name, meta in (node.get("files") or {}).items():
            child = f"{prefix}/{name}" if prefix else name
            if "files" in meta:
                walk(meta, child)
            elif "offset" in meta:
                try:
                    entries.append(AsarEntry(child, int(meta["offset"]),
                                            int(meta.get("size", 0))))
                except (TypeError, ValueError):
                    continue

    walk(header, "")
    return entries, _ASAR_PREAMBLE + json_size


#: Source files worth scanning.  ``.js`` covers the overwhelming majority;
#: the rest are the extensions bundlers emit for ESM/CJS entry points.
_SOURCE_SUFFIXES = (".js", ".cjs", ".mjs")

#: A single minified bundle can be tens of megabytes.  Reading those whole
#: would make the audit unbounded; the flags this layer looks for appear in
#: window-creation call sites, which live near the top of a bundle in
#: practice but are not guaranteed to.  Cap the read and record that we
#: capped it, so a truncated scan is never reported as a clean one.
_MAX_SOURCE_BYTES = 8 * 1024 * 1024

#: ``node_modules`` inside an archive is third-party code.  Its
#: ``webPreferences`` are someone else's defaults, not this app's choices,
#: and flagging them would bury the app's own settings under dependency
#: noise.  Measured: excluding them cut WorkBuddy's candidate files from
#: ~8600 to ~40.
_SKIP_PATH_PARTS = ("node_modules/",)


def iter_asar_sources(path: str) -> Iterator[tuple[str, str, bool]]:
    """Yield ``(entry_path, source_text, truncated)`` for scannable files.

    Never executes anything: bytes are read and decoded, nothing else.
    """
    entries, base = read_asar_index(path)
    with open(path, "rb") as fh:
        for entry in entries:
            if not entry.path.endswith(_SOURCE_SUFFIXES):
                continue
            if any(part in entry.path for part in _SKIP_PATH_PARTS):
                continue
            if entry.size <= 0:
                continue
            truncated = entry.size > _MAX_SOURCE_BYTES
            want = min(entry.size, _MAX_SOURCE_BYTES)
            fh.seek(base + entry.offset)
            raw = fh.read(want)
            yield entry.path, raw.decode("utf-8", "ignore"), truncated


def iter_dir_sources(root: str) -> Iterator[tuple[str, str, bool]]:
    """Same contract as :func:`iter_asar_sources` for an unpacked app."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != "node_modules"]
        for name in filenames:
            if not name.endswith(_SOURCE_SUFFIXES):
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if any(part in rel for part in _SKIP_PATH_PARTS):
                continue
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            if size <= 0:
                continue
            truncated = size > _MAX_SOURCE_BYTES
            try:
                with io.open(full, "rb") as fh:
                    raw = fh.read(min(size, _MAX_SOURCE_BYTES))
            except OSError:
                continue
            yield rel, raw.decode("utf-8", "ignore"), truncated


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

#: ``key : value`` where value is a boolean in either spelling a source can
#: use -- literal, or the minifier's ``!0`` / ``!1``.
#:
#: The key must be a whole identifier: without ``\b`` the pattern also
#: matches ``nodeIntegrationInSubFrames`` when looking for
#: ``nodeIntegration``, and every flag would be reported under the wrong
#: name.
_FLAG_RE = re.compile(
    r"\b(?P<key>[A-Za-z_$][\w$]*)\s*:\s*(?P<val>true|false|!0|!1)\b"
)

#: Flags that grant Node / weaken the renderer, and the value that is risky.
#: ``webviewTag`` is included because a ``<webview>`` can host an arbitrary
#: origin inside a privileged window.
RISKY_FLAGS: dict[str, bool] = {
    "nodeIntegration": True,
    "nodeIntegrationInSubFrames": True,
    "nodeIntegrationInWorker": True,
    "contextIsolation": False,
    "sandbox": False,
    "webSecurity": False,
    "webviewTag": True,
}


@dataclass
class FlagHit:
    """One risky ``webPreferences`` flag found in one source file."""

    key: str
    value: bool
    file: str
    line: int
    snippet: str


@dataclass
class ElectronAudit:
    """Result of auditing one application package."""

    target: str
    files_scanned: int = 0
    files_truncated: int = 0
    hits: list[FlagHit] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def risky_files(self) -> dict[str, list[FlagHit]]:
        out: dict[str, list[FlagHit]] = {}
        for hit in self.hits:
            out.setdefault(hit.file, []).append(hit)
        return out


def _line_of(src: str, index: int) -> int:
    return src.count("\n", 0, index) + 1


def _snippet(src: str, start: int, end: int, width: int = 110) -> str:
    lo = max(0, start - width)
    hi = min(len(src), end + width)
    return " ".join(src[lo:hi].split())


def find_risky_flags(file_path: str, src: str) -> list[FlagHit]:
    """Every risky flag setting in one source text.

    ``RISKY_FLAGS`` stores, per key, the single value that is dangerous --
    so ``contextIsolation: true`` (Electron's default, and what the API
    asks you to write) never reaches this function's hit list, and a
    well-configured application produces nothing.
    """
    hits: list[FlagHit] = []
    for match in _FLAG_RE.finditer(src):
        key = match.group("key")
        if key not in RISKY_FLAGS:
            continue
        raw = match.group("val")
        value = raw in ("true", "!0")
        if RISKY_FLAGS[key] is not value:
            continue
        hits.append(FlagHit(
            key=key,
            value=value,
            file=file_path,
            line=_line_of(src, match.start()),
            snippet=_snippet(src, match.start(), match.end()),
        ))
    return hits


def audit_package(target: str) -> ElectronAudit:
    """Audit an ``.asar`` file or an unpacked app directory.

    A malformed or unreadable target yields an audit with ``errors`` and
    no hits -- never an exception, because a caller scanning a directory
    of applications must get a verdict for each one.
    """
    audit = ElectronAudit(target=target)
    try:
        if os.path.isdir(target):
            sources = iter_dir_sources(target)
        elif os.path.isfile(target):
            sources = iter_asar_sources(target)
        else:
            audit.errors.append(f"not a file or directory: {target}")
            return audit
    except AsarError as exc:
        audit.errors.append(f"asar: {exc}")
        return audit
    except OSError as exc:
        audit.errors.append(f"io: {exc}")
        return audit

    try:
        for path, src, truncated in sources:
            audit.files_scanned += 1
            if truncated:
                audit.files_truncated += 1
            audit.hits.extend(find_risky_flags(path, src))
    except (AsarError, OSError) as exc:
        audit.errors.append(f"read: {exc}")
    return audit


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------

#: How much a flag combination grants.  Node access in the page's own JS
#: world is the strongest single primitive (any HTML injection becomes
#: RCE); isolation being off makes the preload's privileged context
#: reachable from page script.  Two together is worse than either.
_NODE_FLAGS = ("nodeIntegration", "nodeIntegrationInSubFrames",
               "nodeIntegrationInWorker")


def severity_for(flags: dict[str, bool]) -> tuple[str, str]:
    """``(severity, rationale)`` for the risky flags found in ONE window.

    Grouped per file because that is the granularity a reviewer acts on:
    "this window-creation site disables these protections".
    """
    node_any = any(flags.get(k) for k in _NODE_FLAGS)
    no_isolation = flags.get("contextIsolation") is False
    no_sandbox = flags.get("sandbox") is False
    no_websecurity = flags.get("webSecurity") is False
    webview = flags.get("webviewTag") is True

    if node_any and no_isolation:
        return "high", ("Node is reachable from page JS AND the preload "
                       "shares that world -- injected HTML in this "
                       "renderer escalates to code execution")
    if node_any:
        return "high", ("Node is reachable from page JS; any HTML "
                       "injection in this renderer escalates to code "
                       "execution")
    if no_isolation and no_sandbox:
        return "medium", ("renderer is unsandboxed and the preload shares "
                          "the page's JS world")
    if no_websecurity:
        return "medium", ("same-origin policy is disabled for this "
                          "renderer")
    if no_isolation or no_sandbox:
        which = "contextIsolation" if no_isolation else "sandbox"
        return "low", (f"{which} is disabled; on its own this is a "
                       "hardening gap, not a proven escalation path")
    if webview:
        return "low", ("<webview> is enabled; it can host an arbitrary "
                       "origin inside a privileged window")
    return "low", "hardening gap"
