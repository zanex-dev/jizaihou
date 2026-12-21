"""Single-file zero-dependency JRP/1.1 adapter emitter for polyglot ecosystems."""

from __future__ import annotations

from pathlib import Path
import re

ADAPTER_TARGETS: tuple[str, ...] = (
    "node_preload",
    "blender_addon",
    "godot_autoload",
    "python_embed",
)

_FILENAME_MAP: dict[str, str] = {
    "node_preload": "jizaihou_jrp_preload.mjs",
    "blender_addon": "jizaihou_blender_jrp_addon.py",
    "godot_autoload": "jizaihou_godot_jrp_autoload.gd",
    "python_embed": "jizaihou_python_jrp_embed.py",
}

_SAFE_APP_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _sanitize_app_name(app_name: str) -> str:
    cleaned = _SAFE_APP_RE.sub("_", str(app_name or "").strip()).strip("._")
    return cleaned or "app"


def _non_destructive_path(output_dir: Path, filename: str) -> Path:
    base = output_dir / filename
    if not base.exists():
        return base
    stem = base.stem
    suffix = base.suffix
    version = 1
    while True:
        candidate = output_dir / f"{stem}_v{version}{suffix}"
        if not candidate.exists():
            return candidate
        version += 1


def _render_node_preload(app_name: str, port: int) -> str:
    return f'''// SPDX-License-Identifier: MIT
// Copyright (c) 2026 zanex-dev (https://github.com/zanex-dev/jizaihou)
// EXPERIMENTAL Jizaihou JRP/1.1 Node/Electron adapter; inspect_only by default.
// Usage: node --import ./jizaihou_jrp_preload.mjs your_app.mjs
// Enable ALLOW_WRITES explicitly and set JIZAIHOU_AUTH_TOKEN for shared-token writes.
import net from "node:net";
import {{ timingSafeEqual }} from "node:crypto";

const APP_NAME = {app_name!r};
const SLOT_ID = `${{APP_NAME}}-${{process.pid}}`;
const LISTEN_PORT = {port};
const PROTOCOL_VERSION = "1.1";
const ALLOW_WRITES = false;
const AUTH_TOKEN = (() => process.env.JIZAIHOU_AUTH_TOKEN ?? "")();
const MAX_FRAME_BYTES = 1048576;
const MAX_CLIENTS = 16;
const READ_METHODS = new Set(["jrp.handshake", "jrp.inspect", "jrp.inspect_many", "jrp.inspect_batch", "jrp.table"]);
const KNOWN_JRP_WRITE_METHODS = new Set(["jrp.mutate", "jrp.undo", "jrp.redo", "jrp.commit", "jrp.register_entry", "jrp.freeze", "jrp.unfreeze", "jrp.watch", "jrp.unwatch", "jrp.trace_start", "jrp.trace_stop"]);
const METHODS = [
  "jrp.commit",
  "jrp.handshake",
  "jrp.inspect",
  "jrp.inspect_many",
  "jrp.inspect_batch",
  "jrp.mutate",
  "jrp.redo",
  "jrp.register_entry",
  "jrp.table",
  "jrp.undo",
];

const rootState = (globalThis.__JIZAIHOU_ROOT__ ??= globalThis);
const rootKind = rootState === globalThis ? "keys" : "snapshot";
// Only the host may opt public, pure getters on its explicit root into snapshots.
const snapshotGetters = new Set(rootKind === "snapshot" && Array.isArray(globalThis.__JIZAIHOU_SNAPSHOT_GETTERS__)
  ? globalThis.__JIZAIHOU_SNAPSHOT_GETTERS__ : []);
const table = Object.create(null);
const undoStack = [];
const redoStack = [];
let rev = 0;

function safeValue(value, info = {{}}, depth = 0, seen = new WeakSet()) {{
  if (typeof value === "string") return AUTH_TOKEN ? value.split(AUTH_TOKEN).join("[REDACTED]") : value;
  if (value === null || typeof value === "boolean" || typeof value === "number") return value;
  if (typeof value !== "object") return null;
  if (depth >= 8 || seen.has(value)) {{
    info.truncated = true;
    return "[TRUNCATED]";
  }}
  seen.add(value);
  const result = Array.isArray(value) ? [] : Object.create(null);
  const keys = Object.keys(value);
  if (keys.length > 128) info.truncated = true;
  for (const key of keys.slice(0, 128)) {{
    if (info.publicOnly && depth >= 0 && key.startsWith("_")) continue;
    const safeKey = safeValue(key);
    if (["JIZAIHOU_AUTH_TOKEN", "AUTH_TOKEN"].includes(key)) {{
      result[safeKey] = "[REDACTED]";
      continue;
    }}
    const item = Object.getOwnPropertyDescriptor(value, key);
    let field;
    if (item && "value" in item) {{
      field = item.value;
    }} else if (info.publicOnly && value === rootState && snapshotGetters.has(key) && item?.get) {{
      try {{ field = item.get.call(value); }}
      catch {{ info.truncated = true; continue; }}
    }} else {{
      // An unevaluated accessor is missing data, never a JSON null.
      info.truncated = true;
      continue;
    }}
    result[safeKey] = safeValue(field, info, depth + 1, seen);
  }}
  seen.delete(value);
  return result;
}}

function hasPrivateSegment(pathStr) {{
  if (!pathStr || pathStr === ".") return false;
  return String(pathStr).split(".").some((seg) => seg.startsWith("_"));
}}

function resolveParent(pathStr) {{
  if (hasPrivateSegment(pathStr)) {{
    const err = new Error(`Private path segment is forbidden: ${{pathStr}}`);
    err.jrpCode = -32003;
    throw err;
  }}
  const parts = String(pathStr).replace(/\\[([0-9]+)\\](?=\\[|\\.|$)/g, ".$1").split(".").filter(Boolean);
  if (!parts.length || parts.some(key => key.includes("[") || key.includes("]"))) {{
    const err = new Error("Invalid address path");
    err.jrpCode = -32003;
    throw err;
  }}
  let cur = rootState;
  for (let i = 0; i < parts.length - 1; i += 1) {{
    cur = cur?.[parts[i]];
    if (cur === undefined || cur === null) {{
      const err = new Error(`Address not found: ${{pathStr}}`);
      err.jrpCode = -32003;
      throw err;
    }}
  }}
  return [cur, parts[parts.length - 1]];
}}

function inspectPath(pathStr, info) {{
  if (!pathStr || pathStr === ".") {{
    const names = Object.keys(rootState).filter((k) => !k.startsWith("_"));
    const keys = names.slice(0, 64);
    if (rootKind === "keys" && keys.length < names.length) info.truncated = true;
    // The global root only publishes names. An explicit root opts in to values.
    return {{ path: ".", keys, value: rootKind === "keys" ? keys : rootState, rev }};
  }}
  const [parent, leaf] = resolveParent(pathStr);
  if (!(leaf in Object(parent))) throw Object.assign(new Error("Address not found"), {{ jrpCode: -32003 }});
  return {{ path: pathStr, value: ["JIZAIHOU_AUTH_TOKEN", "AUTH_TOKEN"].includes(leaf) ? "[REDACTED]" : parent[leaf], rev }};
}}

function mutatePath(params) {{
  const pathStr = params.path ?? params.address ?? "";
  const [parent, leaf] = resolveParent(pathStr);
  const oldVal = parent[leaf];
  const newVal = params.value;
  if (!params.dry_run) {{
    const existed = Object.hasOwn(parent, leaf);
    const oldLength = Array.isArray(parent) ? parent.length : null;
    parent[leaf] = newVal;
    undoStack.push({{ path: pathStr, oldVal, newVal, existed, oldLength }});
    redoStack.length = 0;
    rev += 1;
  }}
  const after = params.dry_run ? newVal : parent[leaf];
  return {{ path: pathStr, old_value: oldVal, value: after, rev, dry_run: Boolean(params.dry_run),
           diff: {{ before: oldVal, after }} }};
}}

function dispatch(method, params, info) {{
  if (!READ_METHODS.has(method)) {{
    if (!ALLOW_WRITES && KNOWN_JRP_WRITE_METHODS.has(method)) throw Object.assign(new Error("EXPERIMENTAL adapter is inspect_only"), {{ jrpCode: -32004 }});
    if (!KNOWN_JRP_WRITE_METHODS.has(method) && !METHODS.includes(method)) throw Object.assign(new Error("Method not found"), {{ jrpCode: -32601 }});
    const token = params.auth_token ?? params.token;
    const trusted = Buffer.from(AUTH_TOKEN, "utf8");
    const received = Buffer.from(typeof token === "string" ? token : "", "utf8");
    if (!AUTH_TOKEN || typeof token !== "string" || trusted.length !== received.length || !timingSafeEqual(trusted, received)) {{
      throw Object.assign(new Error("Unauthorized: shared token required"), {{ jrpCode: -32001 }});
    }}
    if (!METHODS.includes(method)) throw Object.assign(new Error("Method not found"), {{ jrpCode: -32601 }});
    if (!Number.isSafeInteger(params.expected_rev) || params.expected_rev !== rev) {{
      throw Object.assign(new Error("Revision conflict: expected_rev must match current rev"), {{ jrpCode: -32002 }});
    }}
  }}
  switch (method) {{
    case "jrp.handshake":
      return {{ protocol: "JRP", version: PROTOCOL_VERSION, slot_id: SLOT_ID, app_name: APP_NAME, rev, methods: METHODS,
               auth_required: ALLOW_WRITES, inspect_only: !ALLOW_WRITES, access_mode: ALLOW_WRITES ? "mutable" : "inspect_only",
               capabilities: {{ inspect_batch: true, dry_run: true, strict_expected_rev: true,
                                expected_rev_required: true, commit_mode: "none",
                                root_kind: rootKind, path_mode: "indexed", rev_scope: "slot" }} }};
    case "jrp.table":
      return {{ slot_id: SLOT_ID, app_name: APP_NAME, rev, table }};
    case "jrp.inspect":
      return inspectPath(params.path ?? params.address ?? ".", info);
    case "jrp.inspect_many":
    case "jrp.inspect_batch": {{
      const values = Object.create(null), errors = Object.create(null);
      for (const path of params.paths ?? []) {{
        try {{ values[path] = inspectPath(path, info).value; }}
        catch (err) {{ errors[path] = String(err.message); }}
      }}
      return {{ rev, values, errors }};
    }}
    case "jrp.mutate":
      return mutatePath(params);
    case "jrp.undo": {{
      const rec = undoStack.at(-1);
      if (!rec) return {{ undone: false, rev }};
      const [parent, leaf] = resolveParent(rec.path);
      if (rec.existed) parent[leaf] = rec.oldVal;
      else {{
        delete parent[leaf];
        if (rec.oldLength !== null && Number(leaf) >= rec.oldLength && parent.length === Number(leaf) + 1)
          parent.length = rec.oldLength;
      }}
      undoStack.pop();
      redoStack.push(rec);
      rev += 1;
      return {{ undone: true, path: rec.path, rev }};
    }}
    case "jrp.redo": {{
      const rec = redoStack.at(-1);
      if (!rec) return {{ redone: false, rev }};
      const [parent, leaf] = resolveParent(rec.path);
      parent[leaf] = rec.newVal;
      redoStack.pop();
      undoStack.push(rec);
      rev += 1;
      return {{ redone: true, path: rec.path, rev }};
    }}
    case "jrp.commit":
      return {{ committed: false, commit_mode: "none", rev }};
    case "jrp.register_entry": {{
      const entry = params.entry ?? Object.fromEntries(Object.entries(params).filter(([key]) => !["auth_token", "token", "expected_rev"].includes(key)));
      const key = String(entry.alias || entry.key || entry.path || "entry");
      table[key] = entry;
      rev += 1;
      return {{ registered: key, rev }};
    }}
    default: {{
      const err = new Error(`Method not found: ${{method}}`);
      err.jrpCode = -32601;
      throw err;
    }}
  }}
}}

const clients = new Set();
function cleanup() {{
  for (const socket of clients) socket.destroy();
  clients.clear();
}}
const server = net.createServer((socket) => {{
  if (clients.size >= MAX_CLIENTS) {{ socket.destroy(); return; }}
  clients.add(socket);
  socket.setTimeout(30000, () => socket.destroy());
  socket.on("error", () => socket.destroy());
  socket.on("close", () => clients.delete(socket));
  let buffer = Buffer.alloc(0);
  const rejectFrame = () => {{
    socket.write(JSON.stringify({{ jsonrpc: "2.0", id: null, error: {{ code: -32600, message: "Frame too large" }} }}) + "\\n");
    socket.destroy();
  }};
  socket.on("data", (chunk) => {{
    buffer = Buffer.concat([buffer, chunk]);
    let idx;
    while ((idx = buffer.indexOf("\\n")) >= 0) {{
      if (idx > MAX_FRAME_BYTES) {{ rejectFrame(); return; }}
      const line = buffer.subarray(0, idx).toString("utf8").trim();
      buffer = buffer.subarray(idx + 1);
      if (!line) continue;
      let reqId = null;
      try {{
        const req = JSON.parse(line);
        reqId = req.id ?? null;
        const params = req.params ?? {{}};
        for (const key of ["auth_token", "token"]) {{
          if (req[key] != null) {{ params.auth_token = req[key]; break; }}
        }}
        const single = req.method === "jrp.inspect";
        const batch = req.method === "jrp.inspect_batch" || req.method === "jrp.inspect_many";
        const info = {{ publicOnly: rootKind === "snapshot" && (single || batch) }};
        const result = dispatch(req.method, params, info);
        // Count depth from the inspected value, independent of the result envelope.
        const safe = safeValue(result, info, single ? -1 : batch ? -2 : 0);
        if (info.truncated) safe.truncated = true;
        socket.write(JSON.stringify({{ jsonrpc: "2.0", id: safeValue(reqId), result: safe }}) + "\\n");
      }} catch (err) {{
        const code = typeof err?.jrpCode === "number" ? err.jrpCode : -32603;
        socket.write(`${{JSON.stringify({{ jsonrpc: "2.0", id: reqId, error: {{ code, message: String(err?.message || err) }} }})}}\\n`);
      }}
    }}
    if (buffer.length > MAX_FRAME_BYTES) rejectFrame();
  }});
}});
server.on("close", cleanup);
process.once("exit", cleanup);

server.listen(LISTEN_PORT, "127.0.0.1", () => {{
  if (!LISTEN_PORT) console.error("JRP/1.1 listening on 127.0.0.1:" + server.address().port);
}});
server.unref();
'''


def _render_blender_addon(app_name: str, port: int) -> str:
    return f'''# SPDX-License-Identifier: MIT
# Copyright (c) 2026 zanex-dev (https://github.com/zanex-dev/jizaihou)
"""EXPERIMENTAL Jizaihou Blender adapter; read-only by default.
Enable ALLOW_WRITES explicitly and set JIZAIHOU_AUTH_TOKEN for shared-token writes.
"""

bl_info = {{
    "name": "Jizaihou JRP/1.1 Bridge ({app_name})",
    "author": "Jizaihou",
    "version": (1, 0, 0),
    "blender": (3, 6, 0),
    "category": "Development",
}}

import hmac
import json
import os
import queue
import selectors
import socket
import sys
import threading

import bpy

APP_NAME = {app_name!r}
SLOT_ID = f"{{APP_NAME}}-{{os.getpid()}}"
LISTEN_PORT = {port}
ALLOW_WRITES = False
AUTH_TOKEN = os.environ.get("JIZAIHOU_AUTH_TOKEN", "")
MAX_FRAME_BYTES = 1048576
MAX_CLIENTS = 16
WRITE_METHODS = {{"jrp.mutate", "jrp.undo", "jrp.redo", "jrp.commit", "jrp.register_entry", "jrp.freeze", "jrp.unfreeze", "jrp.watch", "jrp.unwatch", "jrp.trace_start", "jrp.trace_stop"}}
METHODS = [
    "jrp.commit",
    "jrp.handshake",
    "jrp.inspect",
    "jrp.inspect_many",
    "jrp.inspect_batch",
    "jrp.mutate",
    "jrp.redo",
    "jrp.register_entry",
    "jrp.table",
    "jrp.undo",
]

_MAIN_QUEUE = queue.Queue()
_TABLE = {{}}
_UNDO_STACK = []
_REDO_STACK = []
_REV = 0
_STOP = threading.Event()
_SERVER = None
_THREAD = None
_CLIENTS = set()
_GENERATION: int = 0


class _RpcError(RuntimeError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _check_write(params, method):
    if not ALLOW_WRITES:
        raise _RpcError(-32004, "EXPERIMENTAL adapter is inspect_only")
    token = params.get("auth_token", params.get("token"))
    if (not AUTH_TOKEN or not isinstance(token, str)
            or not hmac.compare_digest(token.encode("utf-8", "surrogatepass"), AUTH_TOKEN.encode("utf-8", "surrogatepass"))):
        raise _RpcError(-32001, "Unauthorized: shared token required")
    if method not in METHODS:
        raise _RpcError(-32601, f"Method not found: {{method}}")
    if type(params.get("expected_rev")) is not int or params["expected_rev"] < 0 or params["expected_rev"] != _REV:
        raise _RpcError(-32002, "Revision conflict: expected_rev must match current rev")


def _check_public_path(path: str) -> list[str]:
    parts = [p for p in str(path or "").split(".") if p]
    for seg in parts:
        if seg.startswith("_"):
            raise ValueError(f"Private path segment is forbidden: {{path}}")
    return parts


def _resolve_parent(path: str):
    parts = _check_public_path(path)
    if not parts:
        raise ValueError("Empty address path")
    cur = bpy.context.scene
    for seg in parts[:-1]:
        cur = getattr(cur, seg)
    return cur, parts[-1]


def _inspect_value(path):
    if path in ("", "."):
        return bpy.context.scene.name
    parent, leaf = _resolve_parent(path)
    return getattr(parent, leaf)


def _run_on_main_thread(fn):
    done = queue.Queue(maxsize=1)
    task = {{"state": "queued", "lock": threading.Lock(), "generation": _GENERATION}}
    _MAIN_QUEUE.put((fn, done, task))
    if _STOP.is_set():
        with task["lock"]:
            task["state"] = "cancelled"
        raise RuntimeError("Adapter is stopping")
    try:
        ok, payload = done.get(timeout=5.0)
    except queue.Empty:
        with task["lock"]:
            if task["state"] == "queued":
                task["state"] = "cancelled"
                raise TimeoutError("Main-thread task cancelled before execution") from None
        raise TimeoutError("Execution result unknown; do not retry") from None
    if ok:
        return payload
    raise payload


def _drain_main_queue():
    while not _MAIN_QUEUE.empty():
        fn, done, task = _MAIN_QUEUE.get_nowait()
        with task["lock"]:
            if task.get("generation") != _GENERATION:
                task["state"] = "cancelled"
                done.put((False, RuntimeError("Stale generation cancelled")))
                continue
            if task["state"] == "cancelled":
                continue
            task["state"] = "running"
        try:
            done.put((True, fn()))
        except Exception as exc:
            done.put((False, exc))
        finally:
            with task["lock"]:
                task["state"] = "done"
    return 0.05


def _dispatch(method: str, params: dict):
    global _REV
    if method in WRITE_METHODS:
        _check_write(params, method)
    if method not in METHODS:
        raise _RpcError(-32601, f"Method not found: {{method}}")
    if method == "jrp.handshake":
        return {{
            "protocol": "JRP",
            "version": "1.1",
            "slot_id": SLOT_ID,
            "app_name": APP_NAME,
            "rev": _REV,
            "methods": METHODS,
            "auth_required": ALLOW_WRITES,
            "inspect_only": not ALLOW_WRITES,
            "access_mode": "mutable" if ALLOW_WRITES else "inspect_only",
            "capabilities": {{"inspect_batch": True, "dry_run": True, "strict_expected_rev": True,
                             "expected_rev_required": True, "commit_mode": "none",
                             "root_kind": "scene", "path_mode": "dotted", "rev_scope": "slot"}},
        }}
    if method == "jrp.table":
        return {{"slot_id": SLOT_ID, "app_name": APP_NAME, "rev": _REV, "table": _TABLE}}
    if method in ("jrp.inspect_many", "jrp.inspect_batch"):
        def _do():
            values, errors = {{}}, {{}}
            for path in params.get("paths", []):
                try:
                    values[path] = _inspect_value(path)
                except (ValueError, AttributeError) as exc:
                    errors[path] = str(exc)
            return {{"rev": _REV, "values": values, "errors": errors}}
        return _run_on_main_thread(_do)
    if method == "jrp.inspect":
        path = params.get("path", params.get("address", "."))
        def _do():
            value = _inspect_value(path)
            if path in ("", "."):
                return {{"path": ".", "scene": value, "value": value, "rev": _REV}}
            return {{"path": path, "value": value, "rev": _REV}}
        return _run_on_main_thread(_do)
    if method == "jrp.mutate":
        path = params.get("path", params.get("address", ""))
        value = params.get("value")
        dry_run = bool(params.get("dry_run", False))
        def _do():
            global _REV
            _check_write(params, method)
            parent, leaf = _resolve_parent(path)
            old_val = getattr(parent, leaf)
            if not dry_run:
                setattr(parent, leaf, value)
                _UNDO_STACK.append((path, old_val, value))
                _REDO_STACK.clear()
                _REV += 1
            after = value if dry_run else getattr(parent, leaf)
            return {{"path": path, "old_value": old_val, "value": after, "rev": _REV, "dry_run": dry_run,
                    "diff": {{"before": old_val, "after": after}}}}
        return _run_on_main_thread(_do)
    if method == "jrp.undo":
        def _do():
            global _REV
            _check_write(params, method)
            if not _UNDO_STACK:
                return {{"undone": False, "rev": _REV}}
            path, old_val, new_val = _UNDO_STACK.pop()
            parent, leaf = _resolve_parent(path)
            setattr(parent, leaf, old_val)
            _REDO_STACK.append((path, old_val, new_val))
            _REV += 1
            return {{"undone": True, "path": path, "rev": _REV}}
        return _run_on_main_thread(_do)
    if method == "jrp.redo":
        def _do():
            global _REV
            _check_write(params, method)
            if not _REDO_STACK:
                return {{"redone": False, "rev": _REV}}
            path, old_val, new_val = _REDO_STACK.pop()
            parent, leaf = _resolve_parent(path)
            setattr(parent, leaf, new_val)
            _UNDO_STACK.append((path, old_val, new_val))
            _REV += 1
            return {{"redone": True, "path": path, "rev": _REV}}
        return _run_on_main_thread(_do)
    if method == "jrp.commit":
        def _do():
            _check_write(params, method)
            return {{"committed": False, "commit_mode": "none", "rev": _REV}}
        return _run_on_main_thread(_do)
    if method == "jrp.register_entry":
        def _do():
            global _REV
            _check_write(params, method)
            entry = params.get("entry") or {{k: v for k, v in params.items() if k not in ("auth_token", "token", "expected_rev")}}
            key = str(entry.get("alias") or entry.get("path") or "entry")
            _TABLE[key] = entry
            _REV += 1
            return {{"registered": key, "rev": _REV}}
        return _run_on_main_thread(_do)
    raise LookupError(f"Method not found: {{method}}")


def _serve_loop():
    global _SERVER
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    selector = selectors.DefaultSelector()
    def close_client(conn):
        selector.unregister(conn)
        _CLIENTS.discard(conn)
        conn.close()
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", LISTEN_PORT))
        sock.listen(MAX_CLIENTS)
        if not LISTEN_PORT:
            print(f"JRP/1.1 listening on 127.0.0.1:{{sock.getsockname()[1]}}", file=sys.stderr, flush=True)
        sock.setblocking(False)
        selector.register(sock, selectors.EVENT_READ)
        _SERVER = sock
        while not _STOP.is_set():
            for event_key, events in selector.select(0.05):
                if _STOP.is_set():
                    break
                if event_key.fileobj is sock:
                    try:
                        conn, _ = sock.accept()
                    except BlockingIOError:
                        continue
                    if len(_CLIENTS) >= MAX_CLIENTS:
                        conn.close()
                        continue
                    conn.setblocking(False)
                    _CLIENTS.add(conn)
                    selector.register(conn, selectors.EVENT_READ, (bytearray(), bytearray()))
                    continue
                conn = event_key.fileobj
                buffer, output = event_key.data
                try:
                    if events & selectors.EVENT_WRITE:
                        if output:
                            del output[:conn.send(output)]
                        if not output:
                            if len(buffer) > MAX_FRAME_BYTES:
                                close_client(conn)
                                continue
                            selector.modify(conn, selectors.EVENT_READ, event_key.data)
                    if not events & selectors.EVENT_READ:
                        continue
                    chunk = conn.recv(4096)
                    if not chunk:
                        close_client(conn)
                        continue
                    buffer.extend(chunk)
                    while b"\\n" in buffer:
                        newline = buffer.index(10)
                        if newline > MAX_FRAME_BYTES:
                            break
                        line = bytes(buffer[:newline]).strip()
                        del buffer[:newline + 1]
                        if not line:
                            continue
                        req_id = None
                        try:
                            req = json.loads(line)
                            req_id = req.get("id")
                            params = dict(req.get("params") or {{}})
                            for key in ("auth_token", "token"):
                                if req.get(key) is not None:
                                    params["auth_token"] = req[key]
                                    break
                            result = _dispatch(req.get("method", ""), params)
                            resp = {{"jsonrpc": "2.0", "id": req_id, "result": result}}
                        except _RpcError as exc:
                            resp = {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": exc.code, "message": str(exc)}}}}
                        except (ValueError, AttributeError) as exc:
                            resp = {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32003, "message": str(exc)}}}}
                        except LookupError as exc:
                            resp = {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32601, "message": str(exc)}}}}
                        except Exception as exc:
                            resp = {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32603, "message": str(exc)}}}}
                        output.extend((json.dumps(resp) + "\\n").encode("utf-8"))
                    if len(buffer) > MAX_FRAME_BYTES:
                        output.extend(b'{{"jsonrpc":"2.0","id":null,"error":{{"code":-32600,"message":"Frame too large"}}}}\\n')
                    if output:
                        selector.modify(conn, selectors.EVENT_WRITE if len(buffer) > MAX_FRAME_BYTES else selectors.EVENT_READ | selectors.EVENT_WRITE, event_key.data)
                except BlockingIOError:
                    continue
                except OSError:
                    close_client(conn)
    finally:
        for conn in tuple(_CLIENTS):
            close_client(conn)
        selector.close()
        sock.close()


def register():
    global _SERVER, _THREAD, _GENERATION
    if _THREAD is not None and _THREAD.is_alive():
        return
    _STOP.clear()
    _GENERATION += 1
    _SERVER = None
    bpy.app.timers.register(_drain_main_queue, persistent=True)
    _THREAD = threading.Thread(target=_serve_loop, daemon=True)
    _THREAD.start()


def unregister():
    global _GENERATION
    _GENERATION += 1
    _STOP.set()
    if bpy.app.timers.is_registered(_drain_main_queue):
        bpy.app.timers.unregister(_drain_main_queue)
    while True:
        while not _MAIN_QUEUE.empty():
            _fn, done, task = _MAIN_QUEUE.get_nowait()
            with task["lock"]:
                task["state"] = "cancelled"
            done.put((False, RuntimeError("Adapter unloaded")))
        if _THREAD is None or not _THREAD.is_alive():
            break
        _THREAD.join(timeout=0.05)

'''


def _render_godot_autoload(app_name: str, port: int) -> str:
    return f'''# SPDX-License-Identifier: MIT
# Copyright (c) 2026 zanex-dev (https://github.com/zanex-dev/jizaihou)
# EXPERIMENTAL Jizaihou JRP/1.1 Godot 4 adapter; inspect_only by default.
# Enable ALLOW_WRITES explicitly and set JIZAIHOU_AUTH_TOKEN for shared-token writes.
extends Node

const APP_NAME := {app_name!r}
const LISTEN_PORT := {port}
const PROTOCOL_VERSION := "1.1"
const ALLOW_WRITES := false
const MAX_FRAME_BYTES := 1048576
const READ_METHODS := ["jrp.handshake", "jrp.inspect", "jrp.inspect_many", "jrp.inspect_batch", "jrp.table"]
const KNOWN_WRITE_METHODS := ["jrp.mutate", "jrp.undo", "jrp.redo", "jrp.commit", "jrp.register_entry", "jrp.freeze", "jrp.unfreeze", "jrp.watch", "jrp.unwatch", "jrp.trace_start", "jrp.trace_stop"]
var AUTH_TOKEN := OS.get_environment("JIZAIHOU_AUTH_TOKEN")
const METHODS := [
\t"jrp.commit",
\t"jrp.handshake",
\t"jrp.inspect",
\t"jrp.inspect_many",
\t"jrp.inspect_batch",
\t"jrp.mutate",
\t"jrp.redo",
\t"jrp.register_entry",
\t"jrp.table",
\t"jrp.undo",
]

var _server := TCPServer.new()
var _slot_id := "%s-%d" % [APP_NAME, OS.get_process_id()]
var _peers: Array[StreamPeerTCP] = []
var _buffers: Dictionary = {{}}
var _rev: int = 0
var _table: Dictionary = {{}}
var _undo_stack: Array = []
var _redo_stack: Array = []


func _ready() -> void:
\tvar status := _server.listen(LISTEN_PORT, "127.0.0.1")
\tif status != OK:
\t\tpush_error("JRP listen failed: %s" % status)
\t\tset_process(false)
\telif LISTEN_PORT == 0:
\t\tprint("JRP/1.1 listening on 127.0.0.1:%d" % _server.get_local_port())


func _process(_delta: float) -> void:
\tif _server.is_connection_available():
\t\tvar peer := _server.take_connection()
\t\t_peers.append(peer)
\t\t_buffers[peer] = PackedByteArray()
\tfor peer in _peers.duplicate():
\t\tpeer.poll()
\t\tif peer.get_status() == StreamPeerTCP.STATUS_CONNECTED:
\t\t\tvar buffer: PackedByteArray = _buffers[peer]
\t\t\tvar available: int = peer.get_available_bytes()
\t\t\tif available > 0:
\t\t\t\tvar chunk: Array = peer.get_data(mini(available, MAX_FRAME_BYTES + 1 - buffer.size()))
\t\t\t\tif chunk[0] != OK:
\t\t\t\t\tpeer.disconnect_from_host()
\t\t\t\telse:
\t\t\t\t\tbuffer.append_array(chunk[1])
\t\t\t\t\tvar newline := buffer.find(10)
\t\t\t\t\twhile newline >= 0 and newline <= MAX_FRAME_BYTES:
\t\t\t\t\t\t_handle_line(peer, buffer.slice(0, newline).get_string_from_utf8())
\t\t\t\t\t\tbuffer = buffer.slice(newline + 1)
\t\t\t\t\t\tnewline = buffer.find(10)
\t\t\t\t\tif buffer.size() > MAX_FRAME_BYTES:
\t\t\t\t\t\tpeer.disconnect_from_host()
\t\t\t\t\telse:
\t\t\t\t\t\t_buffers[peer] = buffer
\t\tpeer.poll()
\t\tif peer.get_status() in [StreamPeerTCP.STATUS_DISCONNECTED, StreamPeerTCP.STATUS_ERROR]:
\t\t\tpeer.disconnect_from_host()
\t\t\t_buffers.erase(peer)
\t\t\t_peers.erase(peer)


func _exit_tree() -> void:
\tfor peer in _peers:
\t\tpeer.disconnect_from_host()
\t_peers.clear()
\t_buffers.clear()
\t_server.stop()


func _has_private_segment(path_str: String) -> bool:
\tif path_str == "" or path_str == ".":
\t\treturn false
\tfor seg in path_str.split(".", false):
\t\tif seg.begins_with("_"):
\t\t\treturn true
\treturn false


func _parse_path(path_str: String) -> Array:
\tvar parts: Array = []
\tif path_str in ["", "."] or _has_private_segment(path_str):
\t\treturn parts
\tfor segment in path_str.split("."):
\t\tif segment.is_empty():
\t\t\treturn []
\t\tparts.append(int(segment) if segment.is_valid_int() else segment)
\treturn parts


func _resolve_parent(path_str: String) -> Dictionary:
\tvar parts := _parse_path(path_str)
\tif parts.is_empty():
\t\treturn {{"error": "Invalid or private address path"}}
\tvar current = get_tree().current_scene
\tfor index in range(parts.size()):
\t\tvar key = parts[index]
\t\tif current is Array:
\t\t\tif typeof(key) != TYPE_INT or key < 0 or key >= current.size():
\t\t\t\treturn {{"error": "Array index out of bounds"}}
\t\telif current is Dictionary:
\t\t\tif not current.has(key):
\t\t\t\treturn {{"error": "Address not found"}}
\t\telif current is Object:
\t\t\tvar found := false
\t\t\tfor property in current.get_property_list():
\t\t\t\tif property["name"] == key:
\t\t\t\t\tfound = true
\t\t\t\t\tbreak
\t\t\tif not found:
\t\t\t\treturn {{"error": "Property not found"}}
\t\telse:
\t\t\treturn {{"error": "Invalid address parent"}}
\t\tif index == parts.size() - 1:
\t\t\treturn {{"parent": current, "leaf": key}}
\t\tcurrent = current[key]
\treturn {{"error": "Invalid address path"}}


func _inspect_path(path_str: String) -> Dictionary:
\tif path_str in ["", "."]:
\t\treturn {{"value": get_tree().current_scene.name}}
\tvar location := _resolve_parent(path_str)
\tif location.has("error"):
\t\treturn location
\treturn {{"value": location["parent"][location["leaf"]]}}


func _assign_path(path_str: String, value, dry_run: bool = false) -> Dictionary:
\tvar location := _resolve_parent(path_str)
\tif location.has("error"):
\t\treturn location
\tvar old_value = location["parent"][location["leaf"]]
\tif not dry_run:
\t\tlocation["parent"][location["leaf"]] = value
\treturn {{"old_value": old_value, "value": value if dry_run else location["parent"][location["leaf"]]}}


func _handle_line(peer: StreamPeerTCP, line: String) -> void:
\tvar parsed = JSON.parse_string(line)
\tif typeof(parsed) != TYPE_DICTIONARY:
\t\tpeer.put_data((JSON.stringify({{"jsonrpc": "2.0", "id": null, "error": {{"code": -32700, "message": "Parse error"}}}}) + "\\n").to_utf8_buffer())
\t\treturn
\tvar req_id = parsed.get("id", null)
\tvar method: String = str(parsed.get("method", ""))
\tvar params: Dictionary = parsed.get("params", {{}})
\tfor key in ["auth_token", "token"]:
\t\tif parsed.get(key) != null:
\t\t\tparams["auth_token"] = parsed[key]
\t\t\tbreak
\tvar resp := _dispatch(req_id, method, params)
\tpeer.put_data((JSON.stringify(resp) + "\\n").to_utf8_buffer())


func _dispatch(req_id, method: String, params: Dictionary) -> Dictionary:
\tif method not in READ_METHODS and method in KNOWN_WRITE_METHODS:
\t\tif not ALLOW_WRITES:
\t\t\treturn {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32004, "message": "EXPERIMENTAL adapter is inspect_only"}}}}
\t\tvar token = params.get("auth_token", params.get("token"))
\t\tif AUTH_TOKEN.is_empty() or typeof(token) != TYPE_STRING or not Crypto.new().constant_time_compare(AUTH_TOKEN.to_utf8_buffer(), token.to_utf8_buffer()):
\t\t\treturn {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32001, "message": "Unauthorized: shared token required"}}}}
\t\tif method not in METHODS:
\t\t\treturn {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32601, "message": "Method not found"}}}}
\t\tvar expected_rev = params.get("expected_rev")
\t\t# Godot's JSON parser represents wire numbers as floats; booleans remain invalid.
\t\tif not (typeof(expected_rev) == TYPE_INT or (typeof(expected_rev) == TYPE_FLOAT and is_finite(expected_rev) and is_equal_approx(expected_rev, floor(expected_rev)))) or expected_rev < 0 or expected_rev != _rev:
\t\t\treturn {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32002, "message": "Revision conflict: expected_rev must match current rev"}}}}
\tif method == "jrp.handshake":
\t\treturn {{"jsonrpc": "2.0", "id": req_id, "result": {{
\t\t\t"protocol": "JRP", "version": PROTOCOL_VERSION,
\t\t\t"slot_id": _slot_id,
\t\t\t"app_name": APP_NAME, "rev": _rev, "methods": METHODS, "auth_required": ALLOW_WRITES, "inspect_only": not ALLOW_WRITES,
\t\t\t"access_mode": "mutable" if ALLOW_WRITES else "inspect_only",
\t\t\t"capabilities": {{"inspect_batch": true, "dry_run": true, "strict_expected_rev": true,
\t\t\t\t"expected_rev_required": true, "commit_mode": "none",
\t\t\t\t"root_kind": "scene", "path_mode": "dotted", "rev_scope": "slot"}}
\t\t}}}}
\tif method == "jrp.table":
\t\treturn {{"jsonrpc": "2.0", "id": req_id, "result": {{"slot_id": _slot_id, "app_name": APP_NAME, "rev": _rev, "table": _table}}}}
\tif method in ["jrp.inspect_many", "jrp.inspect_batch"]:
\t\tvar values: Dictionary = {{}}
\t\tvar errors: Dictionary = {{}}
\t\tfor path in params.get("paths", []):
\t\t\tvar result := _dispatch(req_id, "jrp.inspect", {{"path": path}})
\t\t\tif result.has("error"):
\t\t\t\terrors[path] = result["error"]["message"]
\t\t\telse:
\t\t\t\tvalues[path] = result["result"]["value"]
\t\treturn {{"jsonrpc": "2.0", "id": req_id, "result": {{"rev": _rev, "values": values, "errors": errors}}}}
\tif method == "jrp.inspect":
\t\tvar path_str := str(params.get("path", params.get("address", ".")))
\t\tvar inspected := _inspect_path(path_str)
\t\tif inspected.has("error"):
\t\t\treturn {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32003, "message": inspected["error"]}}}}
\t\treturn {{"jsonrpc": "2.0", "id": req_id, "result": {{"path": path_str, "value": inspected["value"], "rev": _rev}}}}
\tif method == "jrp.mutate":
\t\tvar path_str := str(params.get("path", params.get("address", "")))
\t\tvar new_val = params.get("value")
\t\tvar dry_run := bool(params.get("dry_run", false))
\t\tvar assigned := _assign_path(path_str, new_val, dry_run)
\t\tif assigned.has("error"):
\t\t\treturn {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32003, "message": assigned["error"]}}}}
\t\tvar old_val = assigned["old_value"]
\t\tnew_val = assigned["value"]
\t\tif not dry_run:
\t\t\t_undo_stack.append({{"path": path_str, "old": old_val, "new": new_val}})
\t\t\t_redo_stack.clear()
\t\t\t_rev += 1
\t\treturn {{"jsonrpc": "2.0", "id": req_id, "result": {{"path": path_str, "old_value": old_val,
\t\t\t"value": new_val, "rev": _rev, "dry_run": dry_run, "diff": {{"before": old_val, "after": new_val}}}}}}
\tif method == "jrp.undo":
\t\tif _undo_stack.is_empty():
\t\t\treturn {{"jsonrpc": "2.0", "id": req_id, "result": {{"undone": false, "rev": _rev}}}}
\t\tvar rec = _undo_stack.back()
\t\tvar assigned := _assign_path(rec["path"], rec["old"])
\t\tif assigned.has("error"):
\t\t\treturn {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32003, "message": assigned["error"]}}}}
\t\t_undo_stack.pop_back()
\t\t_redo_stack.append(rec)
\t\t_rev += 1
\t\treturn {{"jsonrpc": "2.0", "id": req_id, "result": {{"undone": true, "path": rec["path"], "rev": _rev}}}}
\tif method == "jrp.redo":
\t\tif _redo_stack.is_empty():
\t\t\treturn {{"jsonrpc": "2.0", "id": req_id, "result": {{"redone": false, "rev": _rev}}}}
\t\tvar rec = _redo_stack.back()
\t\tvar assigned := _assign_path(rec["path"], rec["new"])
\t\tif assigned.has("error"):
\t\t\treturn {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32003, "message": assigned["error"]}}}}
\t\t_redo_stack.pop_back()
\t\t_undo_stack.append(rec)
\t\t_rev += 1
\t\treturn {{"jsonrpc": "2.0", "id": req_id, "result": {{"redone": true, "path": rec["path"], "rev": _rev}}}}
\tif method == "jrp.commit":
\t\treturn {{"jsonrpc": "2.0", "id": req_id, "result": {{"committed": false, "commit_mode": "none", "rev": _rev}}}}
\tif method == "jrp.register_entry":
\t\tvar entry: Dictionary = params.get("entry", params).duplicate()
\t\tfor key in ["auth_token", "token", "expected_rev"]:
\t\t\tentry.erase(key)
\t\tvar key := str(entry.get("alias", entry.get("path", "entry")))
\t\t_table[key] = entry
\t\t_rev += 1
\t\treturn {{"jsonrpc": "2.0", "id": req_id, "result": {{"registered": key, "rev": _rev}}}}
\treturn {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32601, "message": "Method not found: %s" % method}}}}
'''


def _render_python_embed(app_name: str, port: int) -> str:
    return f'''# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Copyright (c) 2026 zanex-dev (https://github.com/zanex-dev/jizaihou)
# License: https://polyformproject.org/licenses/noncommercial/1.0.0
# Required Notice: Copyright (c) 2026 zanex-dev (https://github.com/zanex-dev) | Source: https://github.com/zanex-dev/jizaihou. Licensed under PolyForm Noncommercial License 1.0.0. For PolyForm Noncommercial License 1.0.0 materials only, uses outside its Permitted Purpose require prior written authorization from zanex-dev. MIT materials in Dual-License Scope are excluded.
# Depends on the jizaihou runtime; PolyForm Noncommercial License 1.0.0 applies, without the MIT exemption.
"""EXPERIMENTAL Jizaihou JRP/1.1 Embedded Python Slot Helper; inspect_only by default."""

from __future__ import annotations

from typing import Any

from jizaihou.protocol.jrp import JrpSlotServer, mount_reality_slot

APP_NAME = {app_name!r}
LISTEN_PORT = {port}
ALLOW_WRITES = False


def attach_jizaihou_slot(
    root: Any,
    *,
    app_name: str = APP_NAME,
    port: int = LISTEN_PORT,
    auth_token: str | None = None,
    table=None,
    slot_id=None,
    host="127.0.0.1",
    commit_hook=None,
    history_hooks=None,
    max_history=50,
    start=True,
    home=None,
    auto_announce=True,
    allow_writes=ALLOW_WRITES,
) -> JrpSlotServer:
    """Mount a loopback slot; explicitly opt into authenticated writes."""
    if not isinstance(allow_writes, bool):
        raise TypeError("allow_writes must be a bool")
    return mount_reality_slot(
        root,
        app_name=app_name,
        port=port,
        auth_token=auth_token,
        table=table, slot_id=slot_id, host=host, commit_hook=commit_hook,
        history_hooks=history_hooks, max_history=max_history, start=start, home=home, auto_announce=auto_announce,
        access_mode="mutable" if allow_writes else "inspect_only",
    )
'''


class JrpAdapterEmitter:
    """Emits standalone single-file JRP/1.1 bridge adapters without overwriting."""

    def emit(
        self,
        kind: str,
        output_dir: str | Path,
        *,
        app_name: str = "app",
        port: int = 0,
    ) -> Path:
        """Write a single-file JRP/1.1 adapter for the requested ecosystem."""
        if kind not in ADAPTER_TARGETS:
            raise ValueError(
                f"Unsupported adapter target {kind!r}; expected one of {ADAPTER_TARGETS}"
            )
        if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
            raise ValueError(f"Invalid TCP port: {port!r}")

        safe_app = _sanitize_app_name(app_name)
        out_dir = Path(output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        target_path = _non_destructive_path(out_dir, _FILENAME_MAP[kind])

        if kind == "node_preload":
            content = _render_node_preload(safe_app, port)
        elif kind == "blender_addon":
            content = _render_blender_addon(safe_app, port)
        elif kind == "godot_autoload":
            content = _render_godot_autoload(safe_app, port)
        else:
            content = _render_python_embed(safe_app, port)

        target_path.write_text(content, encoding="utf-8")
        return target_path
