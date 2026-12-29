"""Refresh the generated large-file symbol map in AGENTS.md."""

import argparse
import ast
import difflib
from pathlib import Path


BEGIN = "<!-- BEGIN GENERATED SYMBOL MAP -->"
END = "<!-- END GENERATED SYMBOL MAP -->"
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)

# Keep short contracts and private entry points alongside the longest definitions.
LANDMARKS = {
    "export_jct_bundle", "HotkeyChord", "Win32TargetStateError", "GUID", "JizaiRasenPlugin",
    "_jrp_endpoint", "CaptureBackend", "InputBackend", "VisualGrounder", "_run_backup",
    "EscalationPacket", "SignalFactPacket", "SignalSourceProtocol", "SourceCapabilityTier",
}
METHODS = {
    "JizaiEngine": {"backup_manager", "status", "list_native_wal", "recover_native_wal", "execute"},
    "JizaiSQLiteHub": {"backup_fingerprint", "snapshot_to", "reopen"},
    "JizaiBackupManager": {"maybe_backup", "backup_now", "verify_snapshot", "restore_snapshot"},
}


def symbols(source, filename):
    tree = ast.parse(source, filename)
    definitions = [n for n in tree.body if isinstance(n, (*FUNCTIONS, ast.ClassDef))]
    public = [n for n in definitions if not n.name.startswith("_")]
    longest = sorted(public or definitions, key=lambda n: n.end_lineno - n.lineno, reverse=True)[:3]
    for node in definitions:
        if node not in longest and node.name not in LANDMARKS and node.name not in METHODS:
            continue
        label = f"`{node.name}` L{node.lineno}"
        if isinstance(node, ast.ClassDef) and node.name in METHODS:
            methods = {}
            for item in node.body:
                if isinstance(item, FUNCTIONS) and item.name in METHODS[node.name]:
                    # Keep the getter when a property also defines a setter.
                    methods.setdefault(item.name, f"`{item.name}` L{item.lineno}")
            if methods:
                label += " (" + ", ".join(methods.values()) + ")"
        yield label


def map_rows(root):
    def fail_scan(error):
        # Path.walk silently skips missing or unreadable directories by default.
        raise error

    for folder, dirs, files in (root / "jizaihou").walk(on_error=fail_scan):
        dirs[:] = [d for d in dirs if d not in ("_versions", "__pycache__") and not d.startswith(".")]
        for name in files:
            if not name.endswith(".py"):
                continue
            path = folder / name
            source = path.read_text(encoding="utf-8-sig")
            count = source.count("\n") + (1 if source and not source.endswith("\n") else 0)
            if count <= 500:
                continue
            relative = path.relative_to(root).as_posix()
            entries = ", ".join(symbols(source, relative))
            suffix = f": {entries}" if entries else ""
            yield f"- `{relative}` (`{count}L`){suffix}."


def update(root, check):
    guide = root / "AGENTS.md"
    lines = guide.read_text(encoding="utf-8", newline="").splitlines(keepends=True)
    markers = [i for i, line in enumerate(lines) if line.strip() in (BEGIN, END)]
    if [lines[i].strip() for i in markers] != [BEGIN, END]:
        raise ValueError("AGENTS.md needs exactly one ordered pair of symbol map markers")
    start, end = markers
    current = lines[start + 1:end]
    if any(line.lstrip().startswith("#") for line in current):
        raise ValueError("Symbol map markers span a handwritten heading in AGENTS.md")
    newline = "\r\n" if lines[start].endswith("\r\n") else "\n"
    expected = [row + newline for row in sorted(map_rows(root))]
    if current == expected:
        return 0
    if check:
        print("AGENTS.md is stale. Run python -B tools/update_symbol_map.py")
        for line in difflib.unified_diff(current, expected, "AGENTS.md", "generated map", n=0):
            print(line.rstrip("\r\n"))
        return 1
    lines[start + 1:end] = expected
    guide.write_text("".join(lines), encoding="utf-8", newline="")
    print(f"Updated AGENTS.md ({len(expected)} large files).")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Report drift without writing AGENTS.md")
    args = parser.parse_args()
    try:
        raise SystemExit(update(Path(__file__).resolve().parents[1], args.check))
    except (OSError, SyntaxError, ValueError) as exc:
        parser.error(str(exc))
