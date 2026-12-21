"""Standalone JRP/1.1 interoperability check. No jizaihou installation required."""
import argparse
import json
import os
import re
import socket
import sys


def require(ok, message):
    if not ok:
        raise ValueError(message)


def same_value(left, right):
    # Python considers True == 1, including inside lists and dictionaries.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def check_snapshot(root, path, expected):
    """Cross-check portable keys and indices without reimplementing host aliases."""
    parts = list(re.finditer(r"(?:^|\.)([^.\[\]]+)|\[([0-9]+)\]", path))
    if path.startswith("@") or "".join(p[0] for p in parts) != path:
        print(f"SKIP snapshot comparison for host-specific path {path}")
        return
    value = root
    for part in parts:
        key, index = part.groups()
        if index is not None:
            index = int(index)
            require(isinstance(value, list) and index < len(value), f"snapshot lacks index at {path}")
            value = value[index]
        else:
            require(isinstance(value, dict) and key in value, f"snapshot lacks field at {path}")
            value = value[key]
    require(same_value(value, expected), f"snapshot differs from inspect at {path}")
    print("PASS snapshot matches named value")


def check(args):
    token = os.environ.get("JRP_AUTH_TOKEN")
    request_id = 0

    def rpc(method, params, *, missing=False):
        nonlocal request_id
        request_id += 1
        frame = dict(jsonrpc="2.0", id=request_id, method="jrp." + method, params=params)
        if token:
            frame["auth_token"] = token
        with socket.create_connection(("127.0.0.1", args.port), timeout=4) as sock:
            sock.sendall((json.dumps(frame, allow_nan=False) + "\n").encode())
            with sock.makefile("rb") as reader:
                line = reader.readline(4 * 1024 * 1024 + 1)
        require(line.endswith(b"\n"), f"{method} missing or oversized response")
        reply = json.loads(line.decode("utf-8"))
        require(isinstance(reply, dict) and reply.get("jsonrpc") == "2.0"
                and type(reply.get("id")) is int and reply["id"] == request_id,
                f"{method} invalid JSON-RPC envelope or id")
        if "error" in reply:
            error = reply["error"]
            code = error.get("code") if isinstance(error, dict) else None
            require(type(code) is int and "result" not in reply, f"{method} malformed error")
            require(missing and code == -32003, f"{method} returned error {code}")
            return
        require(not missing, f"expected -32003 for missing path {args.missing}")
        result = reply.get("result")
        require(isinstance(result, dict) and type(result.get("rev")) is int and result["rev"] >= 0,
                f"{method} requires a nonnegative integer rev")
        require(type(result.get("truncated", False)) is bool, f"{method} truncated must be boolean")
        if result.get("truncated"):
            require(not args.stable, f"{method} truncated the test data")
            print(f"WARN {method} truncated the response")
        return result

    hello = rpc("handshake", {})
    require(hello.get("protocol") == "JRP" and hello.get("version") == "1.1", "expected JRP/1.1")
    for field in ("slot_id", "app_name"):
        require(isinstance(hello.get(field), str) and hello[field].strip(), f"missing {field}")
    require(type(hello.get("auth_required")) is bool, "auth_required must be boolean")
    methods = hello.get("methods")
    require(isinstance(methods, list) and all(isinstance(m, str) for m in methods)
            and {"jrp.handshake", "jrp.inspect"}.issubset(methods), "missing core methods")
    mode = hello.get("access_mode")
    require(mode in ("inspect_only", "mutable") and hello.get("inspect_only") is (mode == "inspect_only"),
            "inconsistent access mode")
    caps = hello.get("capabilities", {})
    require(isinstance(caps, dict), "capabilities must be an object")
    for flag in ("inspect_batch", "dry_run", "strict_expected_rev", "expected_rev_required"):
        require(flag not in caps or type(caps[flag]) is bool, f"{flag} must be boolean")
    require("commit_mode" not in caps or caps["commit_mode"] in ("none", "hook", "ack"), "unknown commit_mode")
    for key, valid in (("root_kind", ("snapshot", "keys", "scene")),
                       ("path_mode", ("root", "dotted", "indexed")), ("rev_scope", ("slot", "publish"))):
        require(key not in caps or caps[key] in valid, f"unknown {key}")
        if key not in caps:
            print("Unspecified", key)

    def read(path):
        result = rpc("inspect", {"path": path})
        require("value" in result and isinstance(result.get("path"), str), "inspect needs path and value")
        require(path.startswith("@") or result["path"] == path, "inspect returned a different path")
        return result

    root = read(".")
    singles = {".": root["value"]}
    if caps.get("root_kind") == "keys":
        require(isinstance(root["value"], list) and all(isinstance(k, str) for k in root["value"]),
                "keys root needs a list of strings")
    if caps.get("root_kind") == "scene":
        require(isinstance(root["value"], str), "scene root needs a name")
    print("PASS JRP/1.1 handshake + root", mode, caps.get("path_mode", "unknown"))
    if args.path not in (None, ".") or args.missing or args.dry_run:
        require(caps.get("path_mode") != "root", "host only supports the root path")
    if args.path and args.path != ".":
        singles[args.path] = read(args.path)["value"]
        print("PASS named value")
        if args.stable and caps.get("root_kind") == "snapshot":
            check_snapshot(root["value"], args.path, singles[args.path])
    if args.missing:
        rpc("inspect", {"path": args.missing}, missing=True)
        print("PASS missing path")
    if "jrp.inspect_batch" in methods and caps.get("inspect_batch") is not False:
        paths = list(singles) + ([args.missing] if args.missing else [])
        batch = rpc("inspect_batch", {"paths": paths})
        values, errors = batch.get("values"), batch.get("errors")
        require(isinstance(values, dict) and isinstance(errors, dict)
                and all(p in values and p not in errors for p in paths if p != args.missing)
                and (not args.missing or (args.missing in errors and args.missing not in values)),
                "inspect_batch must separate values from errors")
        if args.stable:
            for path, value in singles.items():
                require(same_value(values[path], value), f"inspect_batch differs from inspect at {path}")
            print("PASS batch matches single reads")
        else:
            print("PASS batch structure")
    elif args.stable:
        for path, value in singles.items():
            require(same_value(read(path)["value"], value), f"repeated inspect differs at {path}")
        print("PASS repeated reads match")
    if args.dry_run:
        require(mode == "mutable" and "jrp.mutate" in methods and caps.get("dry_run") is True,
                "host must explicitly offer mutable dry_run")
        path, raw = args.dry_run
        before = read(path)
        requested = json.loads(raw)
        preview = rpc("mutate", dict(path=path, value=requested, dry_run=True, expected_rev=before["rev"]))
        after = read(path)
        diff = preview.get("diff")
        require(preview.get("dry_run") is True and isinstance(diff, dict)
                and "before" in diff and "after" in diff and same_value(diff["before"], before["value"]),
                "dry_run must return diff.before and diff.after")
        require(same_value(diff["after"], requested), "diff.after differs from requested value")
        require(before["rev"] == preview["rev"] == after["rev"] and same_value(before["value"], after["value"]),
                "value or revision changed during preview")
        print("PASS dry_run + diff + readback")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int, help="JRP port on 127.0.0.1. Set JRP_AUTH_TOKEN if required.")
    parser.add_argument("--path", help="known readable path")
    parser.add_argument("--missing", help="known absent path")
    parser.add_argument("--stable", action="store_true",
                        help="for static fixtures, compare snapshot fields, single and batch reads and fail on truncation")
    parser.add_argument("--dry-run", nargs=2, metavar=("PATH", "JSON"),
                        help="send a mutation preview to a disposable test host only")
    options = parser.parse_args()
    try:
        require(1 <= options.port <= 65535, "port must be in 1..65535")
        check(options)
    except (OSError, ValueError, RecursionError) as exc:
        sys.exit(f"FAIL {exc}")
