"""CLI entry point for jizaihou (`jizai`)."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, nullcontext
from dataclasses import asdict
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any, Sequence
import uuid

from jizaihou import __version__

if TYPE_CHECKING:
    from jizaihou.engine import JizaiEngine as _JizaiEngineType

# 延迟绑定引擎类；保留模块级符号以兼容测试中的 patch("jizaihou.cli.JizaiEngine")。
JizaiEngine: Any = None


def _get_engine_cls() -> Any:
    if JizaiEngine is not None:
        return JizaiEngine
    from jizaihou.engine import JizaiEngine as _EngineCls

    return _EngineCls


def _anchor_spec_summary(spec: Any) -> dict[str, Any]:
    return {
        "anchor_id": spec.anchor_id,
        "width": spec.width,
        "height": spec.height,
        "threshold": spec.threshold,
        "offset": list(spec.offset),
        "roi_hint": list(spec.roi_hint) if spec.roi_hint is not None else None,
        "byte_length": len(spec.png_bytes),
    }


def _parse_csv_anchors(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jizai",
        description="Jizaihou — Zero-dependency tiered actuation microkernel CLI",
    )
    parser.add_argument("--version", action="version", version=f"jizaihou {__version__}")
    parser.add_argument("--home", default=None, help="Override JIZAIHOU_HOME directory")
    sub = parser.add_subparsers(dest="command")

    p_ui = sub.add_parser("ui", help="Run the loopback web workbench")
    p_ui.add_argument("--host", default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=0)
    p_ui.add_argument("--token", default=None)
    p_ui.add_argument("--read-only-token", default=None)
    p_ui.add_argument("--theme", default="mystes-pack")
    p_ui.add_argument("--preset", default="moss-tactical")
    p_ui.add_argument("--ui-plugin-dir", action="append", default=[])
    p_ui.add_argument("--suite-home", default=None)
    p_ui.add_argument("--no-browser", action="store_true")
    p_ui.add_argument("--with-mcp", action="store_true")
    p_ui.add_argument("--mcp-read-only", action="store_true")
    p_ui.add_argument("--mcp-framing", choices=("auto", "ndjson", "content-length"), default="auto")
    p_ui.add_argument("--attach-daemon", nargs="?", const="", default=None)
    p_ui.add_argument("--daemon-token", default=None)

    p_daemon = sub.add_parser("daemon", help="Run a single shared loopback engine")
    p_daemon.add_argument("--host", default="127.0.0.1")
    p_daemon.add_argument("--port", type=int, default=0)
    p_daemon.add_argument("--token", default=None)
    p_daemon.add_argument("--with-ui", action="store_true")

    p_run = sub.add_parser('run', help='Controlled CLI implementation/review and cached run card')
    run_sub = p_run.add_subparsers(dest='run_cmd', required=True)
    demo = run_sub.add_parser('demo')
    demo.add_argument('--run-id', default=None)
    demo.add_argument('--answer', choices=('accept', 'reject'))
    demo.add_argument('--wait-sec', type=float, default=15.0)
    execute = run_sub.add_parser('exec')
    execute.add_argument('--cwd', required=True)
    execute.add_argument('--profile-file', required=True)
    execute.add_argument('--run-id')
    execute.add_argument('--answer')
    execute.add_argument('--wait-sec', type=float, default=15.0)
    watch = run_sub.add_parser('watch')
    watch.add_argument('--endpoint', required=True)
    watch.add_argument('--run-id', required=True)
    watch.add_argument('--after-epoch')
    watch.add_argument('--after-seq', type=int)
    watch.add_argument('--hold-s', type=int, default=None,
                       help='Hold the JRP subscription for a fixed number of seconds (requires connection_keepalive)')
    watch.add_argument('--json', action='store_true', dest='as_json')
    for name in ('card', 'snapshot'):
        command = run_sub.add_parser(name)
        command.add_argument('run_id', nargs='?', help='Default: most recently created cached run')
    respond = run_sub.add_parser('respond')
    respond.add_argument('--endpoint', required=True)
    respond.add_argument('--run-id', required=True)
    respond.add_argument('--decision-id', required=True)
    respond.add_argument('--expected-revision', type=int, required=True)
    respond.add_argument('--answer', required=True)

    p_status = sub.add_parser("status", help="Show microkernel status")
    p_status.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")
    p_status.add_argument("--banner", action="store_true", help="Output compact pulse banner")
    p_status.add_argument(
        "--top-processes",
        action="store_true",
        help="Attach a read-only snapshot of top CPU/I/O resource-consuming processes",
    )

    sub.add_parser("windows", help="List visible native windows")

    p_cdp = sub.add_parser("cdp", help="Loopback CDP utilities")
    cdp_sub = p_cdp.add_subparsers(dest="cdp_cmd")
    p_cdp_targets = cdp_sub.add_parser("targets", help="List local CDP targets")
    p_cdp_targets.add_argument("--port", type=int, default=9222)
    p_cdp_eval = cdp_sub.add_parser("eval", help="Evaluate JS on a local CDP WebSocket URL")
    p_cdp_eval.add_argument("--ws-url", required=True)
    p_cdp_eval.add_argument("expression")
    p_cdp_scan = cdp_sub.add_parser("scan", help="Scan local loopback ports for CDP targets")
    p_cdp_scan.add_argument("--ports", default="", help="Comma-separated port numbers")
    p_cdp_scan.add_argument("--timeout", type=float, default=0.5)

    p_act = sub.add_parser("act", help="Execute a single ActionIntent")
    p_act.add_argument("--domain", required=True)
    p_act.add_argument("--operation", required=True)
    p_act.add_argument("--target", default="")
    p_act.add_argument("--params", default="{}", help="JSON object of parameters")

    p_skills = sub.add_parser("skills", help="Manage compiled Jizaishiki skills")
    skills_sub = p_skills.add_subparsers(dest="skills_cmd")
    skills_sub.add_parser("list", help="List compiled skills")
    p_skills_dis = skills_sub.add_parser("disable", help="Suspend a compiled skill")
    p_skills_dis.add_argument("skill_id")
    p_skills_en = skills_sub.add_parser("enable", help="Re-enable a suspended compiled skill")
    p_skills_en.add_argument("skill_id")
    p_skills_rc = skills_sub.add_parser("record-click", help="Record a demonstration click sample")
    p_skills_rc.add_argument("session_id")
    p_skills_rc.add_argument("--hwnd", type=int, required=True)
    p_skills_rc.add_argument("--x", type=int, required=True)
    p_skills_rc.add_argument("--y", type=int, required=True)
    p_skills_rc.add_argument("--button", default="left")
    p_skills_rc.add_argument("--label", default="")
    p_skills_cd = skills_sub.add_parser("compile-demo", help="Compile a recorded demo session into a signed Jizaishiki")
    p_skills_cd.add_argument("session_id")
    p_skills_cd.add_argument("--name", required=True)
    p_skills_cd.add_argument("--domain", default="desktop")
    p_skills_cd.add_argument("--trigger", default="")

    p_uia = sub.add_parser("uia", help="Tier 2 native Win32/UIA semantic tree inspection & actuation")
    uia_sub = p_uia.add_subparsers(dest="uia_cmd")
    p_uia_snap = uia_sub.add_parser("snapshot", help="Capture a pruned native UIA semantic snapshot")
    p_uia_snap.add_argument("--hwnd", type=int, required=True)
    p_uia_snap.add_argument("--query", default="")
    p_uia_inv = uia_sub.add_parser("invoke", help="Invoke a UIA node by node_id or query")
    p_uia_inv.add_argument("--hwnd", type=int, required=True)
    p_uia_inv.add_argument("--node-id", default=None)
    p_uia_inv.add_argument("--query", default="")

    p_audit = sub.add_parser("audit", help="Audit ledger verification")
    audit_sub = p_audit.add_subparsers(dest="audit_cmd")
    audit_sub.add_parser("verify", help="Verify SHA-256 audit hash chain")

    p_backup = sub.add_parser("backup", help="Optional SQLite hot snapshots & auto-backup policy")
    backup_sub = p_backup.add_subparsers(dest="backup_cmd")
    p_bk_status = backup_sub.add_parser("status", help="Show auto-backup policy and snapshot summary")
    p_bk_status.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    p_bk_config = backup_sub.add_parser("config", help="Update and persist auto-backup policy")
    g_bk_en = p_bk_config.add_mutually_exclusive_group()
    g_bk_en.add_argument("--enable", action="store_const", const=True, dest="enabled", default=None, help="Enable auto-backup")
    g_bk_en.add_argument("--disable", action="store_const", const=False, dest="enabled", help="Disable auto-backup")
    g_bk_cor = p_bk_config.add_mutually_exclusive_group()
    g_bk_cor.add_argument("--include-signal-corpus", action="store_const", const=True, dest="include_signal_corpus", default=None, help="Include sanitized signal_corpus .json archive")
    g_bk_cor.add_argument("--no-signal-corpus", action="store_const", const=False, dest="include_signal_corpus", help="Exclude signal_corpus from snapshots")
    g_bk_cls = p_bk_config.add_mutually_exclusive_group()
    g_bk_cls.add_argument("--backup-on-close", action="store_const", const=True, dest="backup_on_close", default=None, help="Trigger backup on engine close when changed")
    g_bk_cls.add_argument("--no-backup-on-close", action="store_const", const=False, dest="backup_on_close", help="Skip backup on engine close")
    p_bk_config.add_argument("--max-snapshots", type=int, default=None, help="Maximum retained snapshots (>= 1)")
    p_bk_config.add_argument("--max-total-mb", type=int, default=None, help="Maximum retained total backup size in MB (>= 1)")
    p_bk_config.add_argument("--min-interval-sec", type=float, default=None, help="Minimum throttle interval in seconds (>= 0)")
    p_bk_config.add_argument("--audit-delta-threshold", type=int, default=None, help="Audit event count delta threshold (>= 1)")
    p_bk_config.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    p_bk_run = backup_sub.add_parser("run", help="Immediately create a verified SQLite hot snapshot")
    p_bk_run.add_argument("--reason", default="manual", help="Snapshot reason label")
    p_bk_run.add_argument("--no-verify-audit", action="store_true", help="Skip audit verification on snapshot copy")
    p_bk_run.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    p_bk_list = backup_sub.add_parser("list", help="List stored snapshots newest first")
    p_bk_list.add_argument("--limit", type=int, default=30, help="Maximum snapshots to list (>= 1)")
    p_bk_list.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    p_bk_verify = backup_sub.add_parser("verify", help="Verify snapshot manifest, SHA-256, and audit chain")
    p_bk_verify.add_argument("snapshot_id", nargs="?", default=None, help="Snapshot ID (defaults to latest)")
    p_bk_verify.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    p_bk_restore = backup_sub.add_parser(
        "restore",
        help="Preflight or restore a verified snapshot into the live database (defaults to --dry-run)",
    )
    p_bk_restore.add_argument("snapshot_id", help="Snapshot ID to preflight or restore")
    g_bk_restore_mode = p_bk_restore.add_mutually_exclusive_group()
    g_bk_restore_mode.add_argument(
        "--dry-run",
        action="store_true",
        dest="dry_run",
        default=None,
        help="Run verification and preflight checks only without modifying the live DB (default)",
    )
    g_bk_restore_mode.add_argument(
        "--apply",
        action="store_true",
        dest="apply_restore",
        default=False,
        help="Actually replace the live DB after creating a pre_restore safety snapshot",
    )
    p_bk_restore.add_argument(
        "--allow-active-daemon",
        action="store_true",
        help="Proceed even if an active daemon holds daemon.lock",
    )
    p_bk_restore.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    p_mcp = sub.add_parser("mcp", help="Run Stdio MCP server")
    p_mcp.add_argument("--read-only", action="store_true", help="Expose read-only tools only")
    p_mcp.add_argument("--framing", choices=("auto", "ndjson", "content-length"), default="auto")
    p_mcp.add_argument("--attach-daemon", nargs="?", const="", default=None)
    p_mcp.add_argument("--daemon-token", default=None)
    for command in (p_mcp, p_ui, p_daemon):
        command.add_argument("--cdp-reuse", action="store_true",
                             help="Use explicit browser consent and task-scoped CDP connections")
    # A distinct command fails closed on older CLIs that ignore unknown mcp flags.
    desktop = sub.add_parser("mcp-desktop", help="Run local MCP with diagnostics and desktop actions only")
    desktop.add_argument("--framing", choices=("auto", "ndjson", "content-length"), default="auto")

    p_trainer = sub.add_parser("trainer", help="Reality trainer & JRP/1.1 live state utilities")
    trainer_sub = p_trainer.add_subparsers(dest="trainer_cmd")
    trainer_sub.add_parser("demo", help="Read two snapshots from a temporary read-only JRP host")

    p_tr_scan = trainer_sub.add_parser("scan", help="Quick-scan a Python repo into a JizaiTrainerTable")
    p_tr_scan.add_argument("repo")
    p_tr_scan.add_argument("--max-files", type=int, default=150)

    p_tr_dig = trainer_sub.add_parser("dig", help="Plan deep source slices for a goal")
    p_tr_dig.add_argument("repo")
    p_tr_dig.add_argument("goal")
    p_tr_dig.add_argument("--top-k", type=int, default=5)

    p_tr_hs = trainer_sub.add_parser("handshake", help="Handshake with a JRP/1.1 loopback endpoint")
    p_tr_hs.add_argument("--endpoint", default=None)
    p_tr_hs.add_argument("--target", default=None)
    p_tr_hs.add_argument("--auth-token", default=None)

    p_tr_tbl = trainer_sub.add_parser("table", help="Fetch trainer table from a JRP/1.1 endpoint")
    p_tr_tbl.add_argument("--endpoint", default=None)
    p_tr_tbl.add_argument("--target", default=None)
    p_tr_tbl.add_argument("--auth-token", default=None)

    p_tr_insp = trainer_sub.add_parser("inspect", help="Inspect live state at a JRP/1.1 endpoint")
    p_tr_insp.add_argument("--endpoint", default=None)
    p_tr_insp.add_argument("--target", default=None)
    p_tr_insp.add_argument("--path", default=".")
    p_tr_insp.add_argument("--auth-token", default=None)

    p_tr_mut = trainer_sub.add_parser("mutate", help="Mutate live state at a JRP/1.1 endpoint")
    p_tr_mut.add_argument("--endpoint", default=None)
    p_tr_mut.add_argument("--target", default=None)
    p_tr_mut.add_argument("--path", default="")
    p_tr_mut.add_argument("--value-json", default=None)
    p_tr_mut.add_argument("--command", dest="trainer_command", default="")
    p_tr_mut.add_argument("--args-json", default=None)
    p_tr_mut.add_argument("--expected-rev", type=int, default=None)
    p_tr_mut.add_argument("--dry-run", action="store_true")
    p_tr_mut.add_argument("--effect", default="")
    p_tr_mut.add_argument("--auth-token", default=None)

    p_tr_undo = trainer_sub.add_parser("undo", help="Undo last mutation on a JRP/1.1 endpoint")
    p_tr_undo.add_argument("--endpoint", default=None)
    p_tr_undo.add_argument("--target", default=None)
    p_tr_undo.add_argument("--auth-token", default=None)

    p_tr_redo = trainer_sub.add_parser("redo", help="Redo undone mutation on a JRP/1.1 endpoint")
    p_tr_redo.add_argument("--endpoint", default=None)
    p_tr_redo.add_argument("--target", default=None)
    p_tr_redo.add_argument("--auth-token", default=None)

    p_tr_commit = trainer_sub.add_parser("commit", help="Commit mutations on a JRP/1.1 endpoint")
    p_tr_commit.add_argument("--endpoint", default=None)
    p_tr_commit.add_argument("--target", default=None)
    p_tr_commit.add_argument("--auth-token", default=None)
    for history in (p_tr_undo, p_tr_redo, p_tr_commit):
        history.add_argument("--expected-rev", type=int, help="Revision from the latest read or write")

    p_tr_slots = trainer_sub.add_parser("slots", help="List active discovered JRP/1.1 slots")
    p_tr_slots.add_argument("--app-name", default=None)
    p_tr_slots.add_argument("--probe", action="store_true")

    for name in ("wal", "recover"):
        p_wal = trainer_sub.add_parser(name, help="Inspect or recover native write-ahead records")
        p_wal.add_argument("--slot-id", default=None)
        p_wal.add_argument("--json", action="store_true")
        if name == "recover":
            p_wal.add_argument("--wal-id", default=None)
            p_wal.add_argument("--dry-run", action="store_true")
        else:
            p_wal.add_argument("--status", choices=("pending", "committed", "failed", "rolled_back"))
            p_wal.add_argument("--limit", type=int, default=50)

    p_tr_ct = trainer_sub.add_parser("ct", help="Manage persisted SQLite .CT trainer tables")
    ct_sub = p_tr_ct.add_subparsers(dest="ct_cmd")
    ct_sub.add_parser("list", help="List stored .CT trainer tables")
    p_ct_show = ct_sub.add_parser("show", help="Show a stored .CT trainer table")
    p_ct_show.add_argument("app_name")
    p_ct_scan = ct_sub.add_parser("scan-save", help="Scan a repo and persist its .CT table")
    p_ct_scan.add_argument("repo")
    p_ct_scan.add_argument("--app-name", default=None)
    p_ct_scan.add_argument("--max-files", type=int, default=150)
    p_ct_scan.add_argument("--force", action="store_true")
    p_ct_del = ct_sub.add_parser("delete", help="Delete a stored .CT trainer table")
    p_ct_del.add_argument("app_name")
    p_ct_exp = ct_sub.add_parser("export", help="Export a stored .CT trainer table as a portable .jct.json bundle")
    p_ct_exp.add_argument("app_name")
    p_ct_exp.add_argument("output_path")
    p_ct_exp.add_argument("--author", default="")
    p_ct_exp.add_argument("--notes", default="")
    p_ct_imp = ct_sub.add_parser("import", help="Import a .jct.json bundle with optional fuzzy rebinding")
    p_ct_imp.add_argument("jct_path")
    p_ct_imp.add_argument("--app-name", default=None)
    p_ct_imp.add_argument("--rebind-repo", default=None)
    p_ct_imp.add_argument("--min-confidence", type=float, default=0.65)
    p_ct_imp.add_argument("--no-save", action="store_true")

    p_tr_launch = trainer_sub.add_parser("launch", help="Launch an unmodified Python target with JRP/1.1")
    p_tr_launch.add_argument("--script", default=None)
    p_tr_launch.add_argument("--module", default=None)
    p_tr_launch.add_argument("--app-name", default=None)
    p_tr_launch.add_argument("--cwd", default=None)
    p_tr_launch.add_argument("--root-expr", default="")
    p_tr_launch.add_argument("--auth-token", default=None)
    p_tr_launch.add_argument("--access-mode", choices=("mutable", "inspect_only"), default="mutable")
    p_tr_launch.add_argument("--wait-timeout", type=float, default=5.0)

    p_tr_emit = trainer_sub.add_parser("emit-adapter", help="Emit a single-file JRP/1.1 bridge adapter")
    p_tr_emit.add_argument(
        "kind",
        choices=("node_preload", "blender_addon", "godot_autoload", "python_embed"),
    )
    p_tr_emit.add_argument("--output-dir", required=True)
    p_tr_emit.add_argument("--app-name", default="app")
    p_tr_emit.add_argument("--port", type=int, default=0)

    p_tr_att = trainer_sub.add_parser("attach", help="Hot-attach JRP/1.1 to a live Python PID or attach a native OS PID")
    p_tr_att.add_argument("--pid", type=int, required=True)
    p_tr_att.add_argument("--native", action="store_true", help="Attach via NativeProcessSlot (Win32 physical memory)")
    p_tr_att.add_argument("--slot-id", default=None)
    p_tr_att.add_argument("--app-name", default=None)
    p_tr_att.add_argument("--root-expr", default="")
    p_tr_att.add_argument("--auth-token", default=None)
    p_tr_att.add_argument("--access-mode", choices=("mutable", "inspect_only"), default=None)
    p_tr_att.add_argument("--wait-timeout", type=float, default=5.0)

    p_tr_det = trainer_sub.add_parser("detach", help="Detach JRP/1.1 from a live Python PID or detach a native slot")
    p_tr_det.add_argument("--pid", type=int, default=None)
    p_tr_det.add_argument("--native", action="store_true", help="Detach a mounted NativeProcessSlot")
    p_tr_det.add_argument("--slot-id", default=None)
    p_tr_det.add_argument("--wait-timeout", type=float, default=3.0)

    p_tr_cdp_m = trainer_sub.add_parser("cdp-mount", help="Mount a CDP WebSocket target as a virtual state slot")
    p_tr_cdp_m.add_argument("--slot-id", required=True)
    p_tr_cdp_m.add_argument("--ws-url", required=True)
    p_tr_cdp_m.add_argument("--app-name", default="cdp_app")
    p_tr_cdp_m.add_argument("--root-expr", default="globalThis")

    p_tr_frz = trainer_sub.add_parser("freeze", help="Freeze a state path at a constant value (0-token daemon)")
    p_tr_frz.add_argument("--endpoint", default=None)
    p_tr_frz.add_argument("--target", default=None)
    p_tr_frz.add_argument("--path", required=True)
    p_tr_frz.add_argument("--value-json", required=True)
    p_tr_frz.add_argument("--interval", type=float, default=0.05)
    p_tr_frz.add_argument("--rule-id", default=None)
    p_tr_frz.add_argument("--auth-token", default=None)

    p_tr_unfrz = trainer_sub.add_parser("unfreeze", help="Remove a freeze rule")
    p_tr_unfrz.add_argument("--endpoint", default=None)
    p_tr_unfrz.add_argument("--target", default=None)
    p_tr_unfrz.add_argument("--rule-id", required=True)
    p_tr_unfrz.add_argument("--auth-token", default=None)

    p_tr_wat = trainer_sub.add_parser("watch", help="Add a conditional trigger watch rule")
    p_tr_wat.add_argument("--endpoint", default=None)
    p_tr_wat.add_argument("--target", default=None)
    p_tr_wat.add_argument("--path", required=True)
    p_tr_wat.add_argument("--condition", required=True)
    p_tr_wat.add_argument("--threshold-json", default="null")
    p_tr_wat.add_argument("--action", default="set_value")
    p_tr_wat.add_argument("--action-path", default="")
    p_tr_wat.add_argument("--action-value-json", default="null")
    p_tr_wat.add_argument("--interval", type=float, default=0.05)
    p_tr_wat.add_argument("--rule-id", default=None)
    p_tr_wat.add_argument("--auth-token", default=None)

    p_tr_unwat = trainer_sub.add_parser("unwatch", help="Remove a watch trigger rule")
    p_tr_unwat.add_argument("--endpoint", default=None)
    p_tr_unwat.add_argument("--target", default=None)
    p_tr_unwat.add_argument("--rule-id", required=True)
    p_tr_unwat.add_argument("--auth-token", default=None)

    p_tr_rules = trainer_sub.add_parser("rules", help="List active freeze/watch rules on a JRP/1.1 endpoint")
    p_tr_rules.add_argument("--endpoint", default=None)
    p_tr_rules.add_argument("--target", default=None)
    p_tr_rules.add_argument("--auth-token", default=None)

    p_tr_hfind = trainer_sub.add_parser("heap-find", help="Find live heap instances and mount them under heap.<alias>")
    p_tr_hfind.add_argument("--endpoint", default=None)
    p_tr_hfind.add_argument("--target", default=None)
    p_tr_hfind.add_argument("--class-name", default="")
    p_tr_hfind.add_argument("--module-prefix", default="")
    p_tr_hfind.add_argument("--attr-names", default="")
    p_tr_hfind.add_argument("--constructor-expr", default="")
    p_tr_hfind.add_argument("--mount-prefix", default="")
    p_tr_hfind.add_argument("--max-results", type=int, default=20)
    p_tr_hfind.add_argument("--auth-token", default=None)

    p_tr_sf = trainer_sub.add_parser("scan-first", help="Start a differential value scan on a live state slot")
    p_tr_sf.add_argument("--endpoint", default=None)
    p_tr_sf.add_argument("--target", default=None)
    p_tr_sf.add_argument("--root-path", default=".")
    p_tr_sf.add_argument("--value-json", default=None)
    p_tr_sf.add_argument("--mode", default="exact")
    p_tr_sf.add_argument("--min-value-json", default=None)
    p_tr_sf.add_argument("--max-value-json", default=None)
    p_tr_sf.add_argument("--range-json", default=None)
    p_tr_sf.add_argument("--value-type", default=None)
    p_tr_sf.add_argument("--native", action="store_true")
    p_tr_sf.add_argument("--pattern", default=None)
    p_tr_sf.add_argument("--alignment", type=int, default=None)
    p_tr_sf.add_argument("--all-regions", action="store_true")
    p_tr_sf.add_argument("--tolerance", type=float, default=1e-6)
    p_tr_sf.add_argument("--max-depth", type=int, default=5)
    p_tr_sf.add_argument("--max-candidates", type=int, default=500)
    p_tr_sf.add_argument("--auth-token", default=None)

    p_tr_sn = trainer_sub.add_parser("scan-next", help="Refine an active differential value scan")
    p_tr_sn.add_argument("--endpoint", default=None)
    p_tr_sn.add_argument("--target", default=None)
    p_tr_sn.add_argument("--mode", default="exact")
    p_tr_sn.add_argument("--value-json", default=None)
    p_tr_sn.add_argument("--min-value-json", default=None)
    p_tr_sn.add_argument("--max-value-json", default=None)
    p_tr_sn.add_argument("--range-json", default=None)
    p_tr_sn.add_argument("--tolerance", type=float, default=1e-6)
    p_tr_sn.add_argument("--auth-token", default=None)

    p_tr_sp = trainer_sub.add_parser("scan-promote", help="Promote a scanned address into active slot and .CT SQLite vault")
    p_tr_sp.add_argument("--endpoint", default=None)
    p_tr_sp.add_argument("--target", default=None)
    p_tr_sp.add_argument("--path", required=True)
    p_tr_sp.add_argument("--name", required=True)
    p_tr_sp.add_argument("--app-name", default=None)
    p_tr_sp.add_argument("--readonly", action="store_true")
    p_tr_sp.add_argument("--on-mutated", default="")
    p_tr_sp.add_argument("--summary", default="")
    p_tr_sp.add_argument("--auth-token", default=None)

    p_tr_wd = trainer_sub.add_parser("watch-diff", help="Compare multi-path live state values against baseline or delay")
    p_tr_wd.add_argument("--endpoint", default=None)
    p_tr_wd.add_argument("--target", default=None)
    p_tr_wd.add_argument("--paths", required=True, help="Comma-separated state paths")
    p_tr_wd.add_argument("--baseline-json", default=None)
    p_tr_wd.add_argument("--delay", type=float, default=0.0)
    p_tr_wd.add_argument("--auth-token", default=None)

    p_tr_ts = trainer_sub.add_parser("trace-start", help="Start live what-writes call/state tracing on a JRP/1.1 slot")
    p_tr_ts.add_argument("--endpoint", default=None)
    p_tr_ts.add_argument("--target", default=None)
    p_tr_ts.add_argument("--watch-paths", default="", help="Comma-separated state paths to watch")
    p_tr_ts.add_argument("--module-filter", default="")
    p_tr_ts.add_argument("--max-events", type=int, default=200)
    p_tr_ts.add_argument("--duration-sec", type=float, default=5.0)
    p_tr_ts.add_argument("--auth-token", default=None)

    p_tr_te = trainer_sub.add_parser("trace-stop", help="Stop active tracing and return distilled command recipes")
    p_tr_te.add_argument("--endpoint", default=None)
    p_tr_te.add_argument("--target", default=None)
    p_tr_te.add_argument("--auth-token", default=None)

    p_tr_td = trainer_sub.add_parser("trace-distill", help="Persist a distilled traced command into the SQLite .CT vault")
    p_tr_td.add_argument("--target", default="app")
    p_tr_td.add_argument("--call-path", required=True)
    p_tr_td.add_argument("--name", default="")
    p_tr_td.add_argument("--app-name", default=None)
    p_tr_td.add_argument("--category", default="mutate")
    p_tr_td.add_argument("--effect", default="external_io")
    p_tr_td.add_argument("--params-json", default=None)
    p_tr_td.add_argument("--summary", default="")

    p_anchor = sub.add_parser("anchor", help="Visual patch anchor catalog and 0-token actuation")
    anchor_sub = p_anchor.add_subparsers(dest="anchor_cmd")

    p_anc_add = anchor_sub.add_parser("add", help="Register a PNG patch as a visual anchor")
    p_anc_add.add_argument("anchor_id")
    p_anc_add.add_argument("png_path")
    p_anc_add.add_argument("--threshold", type=float, default=0.88)
    p_anc_add.add_argument("--offset-x", type=int, default=0)
    p_anc_add.add_argument("--offset-y", type=int, default=0)

    anchor_sub.add_parser("list", help="List registered visual anchors")

    p_anc_loc = anchor_sub.add_parser("locate", help="Locate a registered anchor inside a window")
    p_anc_loc.add_argument("--hwnd", type=int, required=True)
    p_anc_loc.add_argument("anchor_id")

    p_anc_act = anchor_sub.add_parser("act", help="Run a guarded visual precondition + combo rule")
    p_anc_act.add_argument("--hwnd", type=int, required=True)
    p_anc_act.add_argument("--require", default="", help="Comma-separated required anchor IDs")
    p_anc_act.add_argument("--forbid", default="", help="Comma-separated forbidden anchor IDs")
    p_anc_act.add_argument("--target-anchor", default=None)
    p_anc_act.add_argument("--button", default="left")
    p_anc_act.add_argument("--double", action="store_true")
    p_anc_act.add_argument("--hotkey", default="")
    p_anc_act.add_argument("--type-text", default="")
    p_anc_act.add_argument("--wait", type=float, default=0.0)

    p_anc_roi = anchor_sub.add_parser("read-roi", help="Read text/numbers from a window ROI via OCR")
    p_anc_roi.add_argument("--hwnd", type=int, required=True)
    p_anc_roi.add_argument("--roi", default=None, help="x,y,w,h")
    p_anc_roi.add_argument("--lang", default="")

    p_signal = sub.add_parser("signal", help="采集、审计与评测双轨信号语料")
    signal_sub = p_signal.add_subparsers(dest="signal_cmd", required=True)
    p_watch = signal_sub.add_parser("watch", help="只读采集进程与日志事实包")
    p_watch.add_argument("--pid", type=int)
    p_watch.add_argument("--log", action="append", default=[])
    p_watch.add_argument("--once", action="store_true")
    p_watch.add_argument("--duration-sec", type=float, default=0.0)
    p_watch.add_argument("--interval-ms", type=int, default=200)
    p_watch.add_argument("--from-end", action="store_true")
    p_watch.add_argument("--no-recommended", action="store_true")
    p_watch.add_argument("--top-k", type=int, default=5)
    p_extract = signal_sub.add_parser("extract", help="按模板抽取变量槽")
    p_extract.add_argument("--text", required=True)
    p_extract.add_argument("--template", required=True)
    for command in ("record", "ingest", "collect-c", "collect-b", "collect-a", "audit", "bench"):
        command_parser = signal_sub.add_parser(command)
        command_parser.add_argument("--corpus", default=None)
        if command in {"record", "ingest"}:
            command_parser.add_argument("--episode-id", required=True)
            command_parser.add_argument("--track", required=True)
            command_parser.add_argument("--software", required=True)
            command_parser.add_argument("--log-format", required=True)
            command_parser.add_argument("--tier", choices=("A", "B", "C"), default="A")
        if command == "record":
            command_parser.add_argument("--timeout", type=float, default=30.0)
            command_parser.add_argument("argv", nargs=argparse.REMAINDER)
        elif command == "ingest":
            command_parser.add_argument("log_path")
            command_parser.add_argument("--expected-phase", required=True,
                                        choices=("STREAMING", "DEEP_COMPUTING", "BLOCKED_YIELD",
                                                 "SETTLED_DONE", "STALLED_DRIFT"))
            command_parser.add_argument("--long-lived", action="store_true")
            command_parser.add_argument("--exit-code", type=int, help="该次运行的实测退出码，未知时省略")
        elif command in {"collect-c", "collect-a"}:
            command_parser.add_argument("--fast", action="store_true")
            if command == "collect-a":
                command_parser.add_argument("--ingest-spec", default=None)
        elif command == "bench":
            command_parser.add_argument("--detector", choices=("joint", "baseline"), default="joint")
        elif command == "collect-b":
            command_parser.add_argument("--source-dir", default=None)
            command_parser.add_argument("--download", action="store_true")
            command_parser.add_argument("--datasets", default=None)

    return parser


def _run_signal(args: argparse.Namespace) -> int:
    from jizaihou.signal import SignalSanitizer

    try:
        if args.signal_cmd in {"watch", "extract"}:
            from jizaihou.signal import capture_signal_snapshot, extract_template_slots
            if args.signal_cmd == "extract":
                payload = asdict(extract_template_slots(args.text, args.template))
            else:
                payload = capture_signal_snapshot(
                    pid=args.pid, log_paths=args.log, from_end=args.from_end,
                    enable_recommended=not args.no_recommended,
                    duration_sec=0.0 if args.once else args.duration_sec,
                    interval_ms=args.interval_ms, top_k=args.top_k,
                ).to_dict()
            print(json.dumps(payload, ensure_ascii=False))
            return 0
        from jizaihou.signal import SignalBenchmarkRunner, SignalCorpusCollector, resolve_corpus_dir

        corpus = resolve_corpus_dir(args.corpus, home=args.home)
        collector = SignalCorpusCollector()
        command = args.signal_cmd
        code = 0
        if command in {"record", "ingest"}:
            metadata = dict(episode_id=args.episode_id, tier=args.tier, track=args.track,
                            software=args.software, log_format=args.log_format)
            if command == "record":
                argv = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
                bundle = collector.recorder.record_command(
                    argv, timeout_sec=args.timeout, **metadata,
                )
            else:
                bundle = collector.recorder.ingest_log_file(
                    args.log_path, expected_phase=args.expected_phase,
                    long_lived=args.long_lived, exit_code=args.exit_code, **metadata,
                )
            collector._save(bundle, corpus, args.tier)
            payload = asdict(bundle)
        elif command == "collect-c":
            payload = {"collected": [str(path) for path in collector.collect_tier_c(corpus, fast=args.fast)]}
        elif command == "collect-b":
            datasets = None if args.datasets is None else [part.strip() for part in args.datasets.split(",")]
            paths = collector.collect_tier_b(corpus, source_dir=args.source_dir,
                                             download=args.download, datasets=datasets)
            payload = {"collected": [str(path) for path in paths]}
        elif command == "collect-a":
            specs = []
            if args.ingest_spec is not None:
                specs = json.loads(Path(args.ingest_spec).read_text(encoding="utf-8"))
                if not isinstance(specs, list) or any(not isinstance(item, dict) for item in specs):
                    raise ValueError("--ingest-spec 必须是日志导入参数对象组成的 JSON 数组")
            result = collector.collect_tier_a_commands(corpus, fast=args.fast)
            paths = [*result["collected"], *collector.ingest_tier_a_logs(corpus, specs)]
            payload = {"collected": [str(path) for path in paths], "skipped": result["skipped"]}
        elif command == "audit":
            payload = collector.audit_corpus(corpus)
            code = 0 if payload["ok"] else 1
        else:
            from jizaihou.signal import BaselineStubDetector, JointSignalDetector
            detector = JointSignalDetector() if args.detector == "joint" else BaselineStubDetector()
            payload = asdict(SignalBenchmarkRunner().run(corpus, detector))
    except (OSError, ValueError, TypeError) as exc:
        payload = {"ok": False, "error": SignalSanitizer().sanitize_text(str(exc))}
        code = 1
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return code


def _run_backup(
    args: argparse.Namespace,
    parser: argparse.ArgumentParser,
    *,
    engine: JizaiEngine | None = None,
) -> int:
    if not getattr(args, "backup_cmd", None):
        parser.error("Specify backup subcommand: status, config, run, list, verify, or restore")

    from jizaihou.core.storage import JizaiSQLiteHub, resolve_jizai_home
    from jizaihou.security.backup import BackupError, JizaiBackupManager

    hub_ctx: Any = nullcontext(None)
    if engine is None:
        resolved_home = resolve_jizai_home(args.home)
        hub_ctx = JizaiSQLiteHub(home=resolved_home)
    else:
        resolved_home = None

    with hub_ctx as hub:
        mgr = engine.backup_manager if engine is not None else JizaiBackupManager(hub, home=resolved_home)
        try:
            cmd = args.backup_cmd
            if cmd == "status":
                print(json.dumps(mgr.status(), ensure_ascii=False, indent=2))
                return 0
            if cmd == "config":
                updates: dict[str, Any] = {}
                for field in (
                    "enabled",
                    "include_signal_corpus",
                    "backup_on_close",
                    "max_snapshots",
                    "max_total_mb",
                    "min_interval_sec",
                    "audit_delta_threshold",
                ):
                    value = getattr(args, field, None)
                    if value is not None:
                        updates[field] = value
                if updates:
                    mgr.update_policy(updates, persist=True)
                print(json.dumps({"ok": True, **mgr.status()}, ensure_ascii=False, indent=2))
                return 0
            if cmd == "run":
                snap = mgr.backup_now(
                    reason=args.reason,
                    verify_audit=not bool(args.no_verify_audit),
                )
                print(json.dumps({"ok": True, **snap}, ensure_ascii=False, indent=2))
                return 0
            if cmd == "list":
                snapshots = mgr.list_snapshots(limit=args.limit)
                print(
                    json.dumps(
                        {"ok": True, "count": len(snapshots), "snapshots": snapshots},
                        ensure_ascii=False,
                        indent=2,
                    )
                )
                return 0
            if cmd == "verify":
                target_id = args.snapshot_id
                if not target_id:
                    snapshots = mgr.list_snapshots(limit=1)
                    if not snapshots:
                        print(json.dumps({"ok": False, "error": "no_snapshots_found"}, ensure_ascii=False, indent=2))
                        return 1
                    target_id = snapshots[0]["snapshot_id"]
                report = mgr.verify_snapshot(target_id)
                print(json.dumps(report, ensure_ascii=False, indent=2))
                return 0 if report.get("ok") else 1
            if cmd == "restore":
                is_dry_run = not bool(getattr(args, "apply_restore", False))
                result = mgr.restore_snapshot(
                    args.snapshot_id,
                    dry_run=is_dry_run,
                    allow_active_daemon=bool(getattr(args, "allow_active_daemon", False)),
                )
                print(json.dumps(result, ensure_ascii=False, indent=2))
                return 0 if result.get("ok") else 1
        except (BackupError, ValueError, TypeError, OSError) as exc:
            err_payload: dict[str, Any] = {"ok": False, "error": str(exc)}
            err_code = getattr(exc, "code", None)
            if err_code:
                err_payload["error_code"] = err_code
            print(json.dumps(err_payload, ensure_ascii=False, indent=2))
            return 1

    parser.error("Specify backup subcommand: status, config, run, list, verify, or restore")
    return 2


def _trainer_demo() -> int:
    """Run the same Tier 0 watch as the workbench using only local sample data."""
    from tempfile import TemporaryDirectory
    from jizaihou.protocol.jrp import Tier0RealityProtocolDriver, mount_reality_slot

    farm = {"time": 740, "stock": {"bait": 10}}
    fields = ["time", "stock.bait"]
    with TemporaryDirectory(prefix="jizai-demo-") as home:
        with (_get_engine_cls()(home=home, drivers=[Tier0RealityProtocolDriver()], load_plugins=False) as engine,
              mount_reality_slot(farm, app_name="farm", access_mode="inspect_only",
                                 auto_announce=False, home=home) as host):
            hello = engine.jrp_client.handshake(host.endpoint)
            engine.watch_diff("farm", fields, endpoint=host.endpoint)
            farm["stock"]["bait"] += 3
            diff = engine.watch_diff("farm", fields, endpoint=host.endpoint)
    diff["protocol"] = f"{hello['protocol']}/{hello['version']}"
    diff["access_mode"] = hello["access_mode"]
    print(json.dumps(diff, indent=2))
    return 0 if diff["ok"] and diff["changed_count"] == 1 and diff["changes"][1]["delta"] == 3 else 1


def main(
    argv: Sequence[str] | None = None,
    *,
    engine: JizaiEngine | None = None,
) -> int:
    parser = build_parser()
    args, remainder = parser.parse_known_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    if args.command == "trainer" and args.trainer_cmd == "demo":
        if remainder:
            parser.error("unrecognized arguments: " + " ".join(remainder))
        return _trainer_demo()

    if args.command == "signal":
        if remainder:
            parser.error("unrecognized arguments: " + " ".join(remainder))
        return _run_signal(args)

    if args.command == "backup":
        if remainder:
            parser.error("unrecognized arguments: " + " ".join(remainder))
        return _run_backup(args, parser, engine=engine)

    if args.command == 'run':
        if remainder:
            parser.error('unrecognized arguments: ' + ' '.join(remainder))
        from jizaihou.launcher.cli_runner import run_cli
        return run_cli(args, engine=engine)

    owns_engine = engine is None
    if getattr(args, "attach_daemon", None) is not None:
        if engine is not None:
            parser.error("--attach-daemon cannot be combined with an injected engine")
        from jizaihou.bridges.engine_daemon import DaemonEngineClient
        engine_ctx = DaemonEngineClient(args.attach_daemon or None, home=args.home, token=args.daemon_token)
    else:
        engine_ctx = nullcontext(engine) if engine is not None else _get_engine_cls()(
            home=args.home, cdp_reuse=getattr(args, "cdp_reuse", False))
    with engine_ctx as active_engine:
        from jizaihou.core.contracts import ActionIntent

        engine = active_engine
        if getattr(args, "cdp_reuse", False):
            enabled = engine.cdp_reuse if getattr(args, "attach_daemon", None) is not None else engine.cdp_connections
            if not enabled:
                parser.error("--cdp-reuse requires an owner engine started with --cdp-reuse")
        if args.command == "daemon":
            if remainder:
                parser.error("unrecognized arguments: " + " ".join(remainder))
            from jizaihou.bridges.engine_daemon import JizaiEngineDaemon
            from jizaihou.bridges.web_ui import JizaiWebWorkbench

            with ExitStack() as stack:
                daemon = stack.enter_context(JizaiEngineDaemon(engine, host=args.host, port=args.port, token=args.token))
                info = {"daemon": daemon.url, "discovery": str(daemon.discovery_path)}
                if args.with_ui:
                    workbench = stack.enter_context(JizaiWebWorkbench(engine))
                    info["ui"] = workbench.url + "#token=" + workbench.token
                print(json.dumps(info), flush=True)
                try:
                    daemon.wait()
                except KeyboardInterrupt:
                    return 0
            return 0

        if args.command == "ui":
            from urllib.parse import urlencode
            from jizaihou.bridges.web_ui import JizaiWebWorkbench

            if remainder:
                parser.error("unrecognized arguments: " + " ".join(remainder))
            with JizaiWebWorkbench(engine, host=args.host, port=args.port, token=args.token,
                                   plugin_dirs=args.ui_plugin_dir, suite_home=args.suite_home,
                                   read_only_token=args.read_only_token) as workbench:
                url = workbench.url + "#" + urlencode(dict(token=workbench.token, theme=args.theme, preset=args.preset))
                import sys
                print(url, file=sys.stderr if args.with_mcp else sys.stdout, flush=True)
                if not args.no_browser:
                    import webbrowser
                    webbrowser.open(url)
                try:
                    if args.with_mcp:
                        from jizaihou.bridges.mcp_stdio import JizaiMcpServer
                        owner = None if args.mcp_read_only else getattr(workbench, "cdp_owner", None)
                        JizaiMcpServer(engine, read_only=args.mcp_read_only, framing=args.mcp_framing,
                                       cdp_owner=owner).serve_stdio()
                    else:
                        workbench.wait()
                except KeyboardInterrupt:
                    return 0
            return 0

        if args.command == "status":
            if getattr(args, "banner", False):
                print(engine.render_pulse_banner())
                return 0
            payload = {"version": __version__, **engine.status()}
            if getattr(args, "top_processes", False):
                from jizaihou.security.self_health import sample_top_resource_processes

                payload["top_processes"] = sample_top_resource_processes()
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0

        if args.command == "windows":
            print(json.dumps(engine.list_windows(), ensure_ascii=False, indent=2))
            return 0

        if args.command == "cdp":
            if args.cdp_cmd == "targets":
                targets = engine.cdp_client.list_targets(args.port)
                print(json.dumps(targets, ensure_ascii=False, indent=2))
                return 0
            if args.cdp_cmd == "eval":
                receipt = engine.execute(ActionIntent(
                    intent_id=f"cli-cdp-{uuid.uuid4().hex[:8]}", domain="cdp", operation="evaluate_js",
                    target=args.ws_url, params={"ws_url": args.ws_url, "expression": args.expression},
                ))
                res = (receipt.output if receipt.ok else
                       {"ok": False, "error": receipt.error, "receipt": receipt.to_dict()})
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 0 if receipt.ok else 1
            if args.cdp_cmd == "scan":
                ports = (
                    [int(p.strip()) for p in args.ports.split(",") if p.strip()]
                    if args.ports
                    else None
                )
                targets = engine.discover_cdp_targets(ports=ports, timeout=args.timeout)
                print(json.dumps(targets, ensure_ascii=False, indent=2))
                return 0
            parser.error("Specify cdp subcommand: targets, eval, or scan")

        if args.command == "act":
            params = json.loads(args.params)
            intent = ActionIntent(
                intent_id=f"cli-{uuid.uuid4().hex[:8]}",
                domain=args.domain,
                operation=args.operation,
                target=args.target,
                params=params,
            )
            receipt = engine.execute(intent)
            print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
            return 0 if receipt.ok else 1

        if args.command == "skills":
            if args.skills_cmd == "list":
                skills = [s.to_dict() for s in engine.compiler.list_skills()]
                print(json.dumps(skills, ensure_ascii=False, indent=2))
                return 0
            if args.skills_cmd == "disable":
                updated = engine.compiler.disable_skill(args.skill_id)
                print(json.dumps(updated.to_dict() if updated else None, ensure_ascii=False, indent=2))
                return 0 if updated else 1
            if args.skills_cmd == "enable":
                updated = engine.compiler.enable_skill(args.skill_id)
                print(json.dumps(updated.to_dict() if updated else None, ensure_ascii=False, indent=2))
                return 0 if updated else 1
            if args.skills_cmd == "record-click":
                sample = engine.record_demo_click(
                    args.session_id,
                    hwnd=args.hwnd,
                    x=args.x,
                    y=args.y,
                    button=args.button,
                    label=args.label,
                )
                print(json.dumps(sample, ensure_ascii=False, indent=2))
                return 0
            if args.skills_cmd == "compile-demo":
                skill = engine.compile_demo_session(
                    args.session_id,
                    name=args.name,
                    domain=args.domain,
                    trigger_pattern=args.trigger,
                )
                print(json.dumps(skill.to_dict(), ensure_ascii=False, indent=2))
                return 0
            parser.error("Specify skills subcommand: list, disable, enable, record-click, or compile-demo")

        if args.command == "uia":
            if args.uia_cmd == "snapshot":
                intent = ActionIntent(
                    intent_id=f"cli-uia-snap-{uuid.uuid4().hex[:8]}",
                    domain="desktop",
                    operation="snapshot",
                    target=str(args.hwnd),
                    params={"hwnd": args.hwnd, "query": args.query},
                )
                receipt = engine.execute(intent)
                print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
                return 0 if receipt.ok else 1
            if args.uia_cmd == "invoke":
                params: dict[str, Any] = {"hwnd": args.hwnd, "query": args.query}
                if args.node_id:
                    params["node_id"] = args.node_id
                intent = ActionIntent(
                    intent_id=f"cli-uia-inv-{uuid.uuid4().hex[:8]}",
                    domain="desktop",
                    operation="invoke",
                    target=str(args.hwnd),
                    params=params,
                )
                receipt = engine.execute(intent)
                print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
                return 0 if receipt.ok else 1
            parser.error("Specify uia subcommand: snapshot or invoke")

        if args.command == "audit":
            if args.audit_cmd == "verify":
                info = engine.verify_audit()
                print(json.dumps(info, ensure_ascii=False, indent=2))
                return 0 if info.get("ok") else 1
            parser.error("Specify audit subcommand: verify")

        if args.command in ("mcp", "mcp-desktop"):
            import os
            from jizaihou.bridges.mcp_stdio import JizaiMcpServer

            if remainder:
                parser.error("unrecognized arguments: " + " ".join(remainder))
            server = JizaiMcpServer(engine, read_only=getattr(args, "read_only", False),
                                    desktop_only=args.command == "mcp-desktop", framing=args.framing)
            shared = os.environ.pop("JIZAIHOU_CDP_SHARE_KEY", "")
            if shared and args.command == "mcp" and args.cdp_reuse and not args.read_only:
                if os.name != "nt" or args.attach_daemon is not None:
                    parser.error("Shared browser connections require a local Windows MCP")
                engine.cdp_connections.enable_sharing(server.cdp_owner, shared)
            server.serve_stdio()
            return 0

        if args.command == "trainer":
            if args.trainer_cmd == "scan":
                table = engine.scan_trainer_table(args.repo, max_files=args.max_files)
                print(json.dumps(table.to_dict(), ensure_ascii=False, indent=2))
                return 0
            if args.trainer_cmd == "dig":
                slices = engine.dig_deeper(args.repo, args.goal, top_k=args.top_k)
                payload = {
                    "goal": args.goal,
                    "slices": [asdict(s) for s in slices],
                }
                print(json.dumps(payload, ensure_ascii=False, indent=2))
                return 0
            def _resolve_ep() -> str:
                if args.endpoint:
                    return str(args.endpoint)
                if args.target:
                    ep = engine.slot_discovery.resolve_endpoint(str(args.target))
                    if ep is not None:
                        return ep
                    parser.error(f"No active discovered slot matching target {args.target!r}")
                parser.error("Specify either --endpoint or --target")

            if args.trainer_cmd == "handshake":
                res = engine.jrp_client.handshake(_resolve_ep(), auth_token=args.auth_token)
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 0
            if args.trainer_cmd == "table":
                res = engine.jrp_client.table(_resolve_ep(), auth_token=args.auth_token)
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 0
            if args.trainer_cmd == "inspect":
                res = engine.jrp_client.inspect(
                    _resolve_ep(),
                    path=args.path,
                    auth_token=args.auth_token,
                )
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 0
            if args.trainer_cmd == "mutate":
                if not args.endpoint and not args.target:
                    parser.error("Specify either --endpoint or --target")
                params: dict[str, object] = {
                    "path": args.path,
                    "command": args.trainer_command,
                    "dry_run": bool(args.dry_run),
                }
                if args.endpoint:
                    params["endpoint"] = args.endpoint
                if args.value_json is not None:
                    params["value"] = json.loads(args.value_json)
                if args.args_json is not None:
                    params["args"] = json.loads(args.args_json)
                if args.expected_rev is not None:
                    params["expected_rev"] = args.expected_rev
                if args.effect:
                    params["effect"] = args.effect
                if args.auth_token is not None:
                    params["auth_token"] = args.auth_token
                intent = ActionIntent(
                    intent_id=f"cli-tr-{uuid.uuid4().hex[:8]}",
                    domain="reality",
                    operation="state_mutate",
                    target=str(args.target or args.endpoint),
                    params=params,
                )
                receipt = engine.execute(intent)
                print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
                return 0 if receipt.ok else 1
            if args.trainer_cmd in ("undo", "redo", "commit"):
                if not args.endpoint and not args.target:
                    parser.error("Specify either --endpoint or --target")
                params = {}
                if args.endpoint:
                    params["endpoint"] = args.endpoint
                if args.auth_token is not None:
                    params["auth_token"] = args.auth_token
                if args.expected_rev is not None:
                    params["expected_rev"] = args.expected_rev
                intent = ActionIntent(
                    intent_id=f"cli-tr-{uuid.uuid4().hex[:8]}",
                    domain="reality",
                    operation=f"state_{args.trainer_cmd}",
                    target=str(args.target or args.endpoint),
                    params=params,
                )
                receipt = engine.execute(intent)
                print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
                return 0 if receipt.ok else 1
            if args.trainer_cmd == "slots":
                slots = engine.list_live_slots(
                    app_name=args.app_name,
                    probe_handshake=bool(args.probe),
                )
                print(json.dumps(slots, ensure_ascii=False, indent=2))
                return 0
            if args.trainer_cmd in ("wal", "recover"):
                if args.trainer_cmd == "wal":
                    result = active_engine.list_native_wal(slot_id=args.slot_id,
                                                           status=args.status, limit=args.limit)
                else:
                    result = active_engine.recover_native_wal(slot_id=args.slot_id,
                                                              wal_id=args.wal_id, dry_run=args.dry_run)
                print(json.dumps(result, ensure_ascii=False, indent=2))
                return 0
            if args.trainer_cmd == "ct":
                if args.ct_cmd == "list":
                    items = engine.kernel.storage.list_trainer_tables()
                    print(json.dumps(items, ensure_ascii=False, indent=2))
                    return 0
                if args.ct_cmd == "show":
                    item = engine.kernel.storage.get_trainer_table(args.app_name)
                    print(json.dumps(item, ensure_ascii=False, indent=2))
                    return 0 if item is not None else 1
                if args.ct_cmd == "scan-save":
                    table, cached = engine.build_or_load_ct_table(
                        args.repo,
                        app_name=args.app_name,
                        max_files=args.max_files,
                        force_rescan=bool(args.force),
                    )
                    payload = {"cached": cached, "table": table.to_dict()}
                    print(json.dumps(payload, ensure_ascii=False, indent=2))
                    return 0
                if args.ct_cmd == "delete":
                    deleted = engine.kernel.storage.delete_trainer_table(args.app_name)
                    print(
                        json.dumps(
                            {"app_name": args.app_name, "deleted": deleted},
                            ensure_ascii=False,
                            indent=2,
                        )
                    )
                    return 0 if deleted else 1
                if args.ct_cmd == "export":
                    res = engine.export_jct_file(
                        args.app_name,
                        args.output_path,
                        author=args.author,
                        notes=args.notes,
                    )
                    print(json.dumps(res, ensure_ascii=False, indent=2))
                    return 0 if res.get("ok") else 1
                if args.ct_cmd == "import":
                    res = engine.import_jct_file(
                        args.jct_path,
                        app_name=args.app_name,
                        rebind_repo=args.rebind_repo,
                        min_confidence=args.min_confidence,
                        save=not bool(args.no_save),
                    )
                    print(json.dumps(res, ensure_ascii=False, indent=2))
                    return 0 if res.get("ok") else 1
                parser.error("Specify trainer ct subcommand: list, show, scan-save, delete, export, or import")
            if args.trainer_cmd == "launch":
                proc = engine.launch_python_target(
                    script=args.script,
                    module=args.module,
                    args=remainder,
                    app_name=args.app_name,
                    cwd=args.cwd,
                    root_expr=args.root_expr,
                    auth_token=args.auth_token,
                    wait_timeout=args.wait_timeout,
                    access_mode=args.access_mode,
                    detached=owns_engine,
                )
                payload = {
                    "pid": proc.pid,
                    "slot_id": proc.slot_id,
                    "app_name": proc.app_name,
                    "endpoint": proc.endpoint,
                    "access_mode": args.access_mode,
                }
                print(json.dumps(payload, ensure_ascii=False, indent=2))
                return 0
            if args.trainer_cmd == "emit-adapter":
                out_path = engine.emit_jrp_adapter(
                    args.kind,
                    args.output_dir,
                    app_name=args.app_name,
                    port=args.port,
                )
                payload = {
                    "kind": args.kind,
                    "path": str(out_path),
                    "app_name": args.app_name,
                    "port": args.port,
                }
                print(json.dumps(payload, ensure_ascii=False, indent=2))
                return 0
            if args.trainer_cmd == "attach":
                if args.native:
                    effective_mode = args.access_mode or "inspect_only"
                    slot = engine.attach_native_pid(
                        args.pid,
                        slot_id=args.slot_id,
                        app_name=args.app_name or "",
                        inspect_only=(effective_mode != "mutable"),
                    )
                    payload = {
                        "slot_id": slot.slot_id,
                        "pid": slot.pid,
                        "app_name": slot.app_name,
                        "slot_type": "native",
                        "inspect_only": slot.inspect_only,
                    }
                    print(json.dumps(payload, ensure_ascii=False, indent=2))
                    return 0
                handle = engine.attach_python_pid(
                    args.pid,
                    app_name=args.app_name,
                    root_expr=args.root_expr,
                    auth_token=args.auth_token,
                    wait_timeout=args.wait_timeout,
                    access_mode=args.access_mode or "mutable",
                )
                print(json.dumps(handle.to_dict(), ensure_ascii=False, indent=2))
                return 0
            if args.trainer_cmd == "detach":
                if args.native:
                    target_key = args.slot_id if args.slot_id else args.pid
                    if target_key is None:
                        parser.error("Specify --pid or --slot-id when detaching a native slot")
                    res = engine.detach_native_pid(target_key)
                    print(json.dumps(res, ensure_ascii=False, indent=2))
                    return 0 if res.get("detached", False) else 1
                if args.pid is None:
                    parser.error("--pid is required when detaching a Python slot")
                res = engine.detach_python_pid(args.pid, wait_timeout=args.wait_timeout)
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 0 if res.get("detached", False) else 1
            if args.trainer_cmd == "cdp-mount":
                slot = engine.mount_cdp_slot(
                    args.slot_id,
                    args.ws_url,
                    app_name=args.app_name,
                    root_expr=args.root_expr,
                )
                payload = {
                    "slot_id": args.slot_id,
                    "app_name": slot.app_name,
                    "ws_url": args.ws_url,
                    "root_expr": args.root_expr,
                }
                print(json.dumps(payload, ensure_ascii=False, indent=2))
                return 0
            if args.trainer_cmd == "freeze":
                if not args.endpoint and not args.target:
                    parser.error("Specify either --endpoint or --target")
                params = {
                    "path": args.path,
                    "value": json.loads(args.value_json),
                    "interval": args.interval,
                }
                if args.endpoint:
                    params["endpoint"] = args.endpoint
                if args.rule_id:
                    params["rule_id"] = args.rule_id
                if args.auth_token is not None:
                    params["auth_token"] = args.auth_token
                intent = ActionIntent(
                    intent_id=f"cli-frz-{uuid.uuid4().hex[:8]}",
                    domain="reality",
                    operation="state_freeze",
                    target=str(args.target or args.endpoint),
                    params=params,
                )
                receipt = engine.execute(intent)
                print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
                return 0 if receipt.ok else 1
            if args.trainer_cmd in ("unfreeze", "unwatch"):
                if not args.endpoint and not args.target:
                    parser.error("Specify either --endpoint or --target")
                params = {"rule_id": args.rule_id}
                if args.endpoint:
                    params["endpoint"] = args.endpoint
                if args.auth_token is not None:
                    params["auth_token"] = args.auth_token
                intent = ActionIntent(
                    intent_id=f"cli-tr-{uuid.uuid4().hex[:8]}",
                    domain="reality",
                    operation=f"state_{args.trainer_cmd}",
                    target=str(args.target or args.endpoint),
                    params=params,
                )
                receipt = engine.execute(intent)
                print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
                return 0 if receipt.ok else 1
            if args.trainer_cmd == "watch":
                if not args.endpoint and not args.target:
                    parser.error("Specify either --endpoint or --target")
                params = {
                    "path": args.path,
                    "condition": args.condition,
                    "threshold": json.loads(args.threshold_json),
                    "action": args.action,
                    "action_path": args.action_path or args.path,
                    "action_value": json.loads(args.action_value_json),
                    "interval": args.interval,
                }
                if args.endpoint:
                    params["endpoint"] = args.endpoint
                if args.rule_id:
                    params["rule_id"] = args.rule_id
                if args.auth_token is not None:
                    params["auth_token"] = args.auth_token
                intent = ActionIntent(
                    intent_id=f"cli-wat-{uuid.uuid4().hex[:8]}",
                    domain="reality",
                    operation="state_watch",
                    target=str(args.target or args.endpoint),
                    params=params,
                )
                receipt = engine.execute(intent)
                print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
                return 0 if receipt.ok else 1
            if args.trainer_cmd == "rules":
                res = engine.jrp_client.rules(_resolve_ep(), auth_token=args.auth_token)
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 0
            if args.trainer_cmd == "heap-find":
                if not args.endpoint and not args.target:
                    parser.error("Specify either --endpoint or --target")
                params = {
                    "class_name": args.class_name,
                    "module_prefix": args.module_prefix,
                    "attr_names": [a.strip() for a in args.attr_names.split(",") if a.strip()],
                    "constructor_expr": args.constructor_expr,
                    "mount_prefix": args.mount_prefix,
                    "max_results": args.max_results,
                }
                if args.endpoint:
                    params["endpoint"] = args.endpoint
                if args.auth_token is not None:
                    params["auth_token"] = args.auth_token
                intent = ActionIntent(
                    intent_id=f"cli-hfind-{uuid.uuid4().hex[:8]}",
                    domain="reality",
                    operation="state_heap_find",
                    target=str(args.target or args.endpoint),
                    params=params,
                )
                receipt = engine.execute(intent)
                print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
                return 0 if receipt.ok else 1
            if args.trainer_cmd == "scan-first":
                if not args.endpoint and not args.target:
                    parser.error("Specify either --endpoint or --target")
                params = {
                    "root_path": args.root_path,
                    "mode": args.mode,
                    "tolerance": args.tolerance,
                    "max_depth": args.max_depth,
                    "max_candidates": args.max_candidates,
                }
                if args.value_json is not None:
                    params["value"] = json.loads(args.value_json)
                if args.min_value_json is not None:
                    params["min_value"] = json.loads(args.min_value_json)
                if args.max_value_json is not None:
                    params["max_value"] = json.loads(args.max_value_json)
                if args.range_json is not None:
                    params["range"] = json.loads(args.range_json)
                if args.value_type is not None:
                    params["value_type"] = args.value_type
                if args.native:
                    params["native"] = True
                if args.pattern is not None:
                    params["pattern"] = args.pattern
                if args.alignment is not None:
                    params["alignment"] = args.alignment
                if args.all_regions:
                    params["writable_only"] = False
                if args.endpoint:
                    params["endpoint"] = args.endpoint
                if args.auth_token is not None:
                    params["auth_token"] = args.auth_token
                intent = ActionIntent(
                    intent_id=f"cli-sf-{uuid.uuid4().hex[:8]}",
                    domain="reality",
                    operation="state_scan_first",
                    target=str(args.target or args.endpoint),
                    params=params,
                )
                receipt = engine.execute(intent)
                print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
                return 0 if receipt.ok else 1
            if args.trainer_cmd == "scan-next":
                if not args.endpoint and not args.target:
                    parser.error("Specify either --endpoint or --target")
                params = {
                    "mode": args.mode,
                    "tolerance": args.tolerance,
                }
                if args.value_json is not None:
                    params["value"] = json.loads(args.value_json)
                if args.min_value_json is not None:
                    params["min_value"] = json.loads(args.min_value_json)
                if args.max_value_json is not None:
                    params["max_value"] = json.loads(args.max_value_json)
                if args.range_json is not None:
                    params["range"] = json.loads(args.range_json)
                if args.endpoint:
                    params["endpoint"] = args.endpoint
                if args.auth_token is not None:
                    params["auth_token"] = args.auth_token
                intent = ActionIntent(
                    intent_id=f"cli-sn-{uuid.uuid4().hex[:8]}",
                    domain="reality",
                    operation="state_scan_next",
                    target=str(args.target or args.endpoint),
                    params=params,
                )
                receipt = engine.execute(intent)
                print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
                return 0 if receipt.ok else 1
            if args.trainer_cmd == "scan-promote":
                if not args.endpoint and not args.target:
                    parser.error("Specify either --endpoint or --target")
                res = engine.promote_scanned_address(
                    str(args.target or args.endpoint),
                    args.path,
                    name=args.name,
                    app_name=args.app_name,
                    writable=not bool(args.readonly),
                    on_mutated=args.on_mutated,
                    summary=args.summary,
                    endpoint=args.endpoint,
                    auth_token=args.auth_token,
                )
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 0 if res.get("ok") else 1
            if args.trainer_cmd == "watch-diff":
                if not args.endpoint and not args.target:
                    parser.error("Specify either --endpoint or --target")
                paths = [p.strip() for p in args.paths.split(",") if p.strip()]
                baseline = json.loads(args.baseline_json) if args.baseline_json is not None else None
                res = engine.watch_diff(
                    str(args.target or args.endpoint),
                    paths,
                    baseline=baseline,
                    sample_delay_sec=args.delay,
                    endpoint=args.endpoint,
                    auth_token=args.auth_token,
                )
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 0 if res.get("ok") else 1
            if args.trainer_cmd == "trace-start":
                if not args.endpoint and not args.target:
                    parser.error("Specify either --endpoint or --target")
                watch_paths = [p.strip() for p in args.watch_paths.split(",") if p.strip()]
                params: dict[str, Any] = {
                    "watch_paths": watch_paths,
                    "module_filter": args.module_filter,
                    "max_events": args.max_events,
                    "duration_sec": args.duration_sec,
                }
                if args.endpoint:
                    params["endpoint"] = args.endpoint
                if args.auth_token:
                    params["auth_token"] = args.auth_token
                intent = ActionIntent(
                    intent_id=f"cli-trace-start-{uuid.uuid4().hex[:10]}",
                    domain="reality",
                    operation="state_trace_start",
                    target=str(args.target or args.endpoint),
                    params=params,
                )
                receipt = engine.execute(intent)
                print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
                return 0 if receipt.ok else 1
            if args.trainer_cmd == "trace-stop":
                if not args.endpoint and not args.target:
                    parser.error("Specify either --endpoint or --target")
                params = {}
                if args.endpoint:
                    params["endpoint"] = args.endpoint
                if args.auth_token:
                    params["auth_token"] = args.auth_token
                intent = ActionIntent(
                    intent_id=f"cli-trace-stop-{uuid.uuid4().hex[:10]}",
                    domain="reality",
                    operation="state_trace_stop",
                    target=str(args.target or args.endpoint),
                    params=params,
                )
                receipt = engine.execute(intent)
                print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
                return 0 if receipt.ok else 1
            if args.trainer_cmd == "trace-distill":
                params_schema = json.loads(args.params_json) if args.params_json is not None else None
                res = engine.distill_traced_command(
                    args.target,
                    args.call_path,
                    name=args.name,
                    app_name=args.app_name,
                    category=args.category,
                    effect=args.effect,
                    params_schema=params_schema,
                    summary=args.summary,
                )
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 0 if res.get("ok") else 1
            parser.error(
                "Specify trainer subcommand: scan, dig, handshake, table, inspect, mutate, undo, redo, commit, slots, ct, launch, emit-adapter, attach, detach, cdp-mount, freeze, unfreeze, watch, unwatch, rules, heap-find, scan-first, scan-next, scan-promote, watch-diff, trace-start, trace-stop, or trace-distill"
            )

        if args.command == "anchor":
            if args.anchor_cmd == "add":
                spec = engine.anchor_catalog.register_file(
                    args.anchor_id,
                    args.png_path,
                    threshold=args.threshold,
                    offset=(args.offset_x, args.offset_y),
                )
                print(json.dumps(_anchor_spec_summary(spec), ensure_ascii=False, indent=2))
                return 0
            if args.anchor_cmd == "list":
                items = [_anchor_spec_summary(s) for s in engine.anchor_catalog.list_anchors()]
                print(json.dumps(items, ensure_ascii=False, indent=2))
                return 0
            if args.anchor_cmd == "locate":
                res = engine.locate_anchor(args.hwnd, args.anchor_id)
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 0 if res.get("found") else 1
            if args.anchor_cmd == "act":
                act_params: dict[str, Any] = {
                    "hwnd": args.hwnd,
                    "require_anchors": _parse_csv_anchors(args.require),
                    "forbid_anchors": _parse_csv_anchors(args.forbid),
                    "target_anchor": args.target_anchor,
                    "button": args.button,
                    "double": bool(args.double),
                    "hotkey": args.hotkey,
                    "type_text": args.type_text,
                    "wait_timeout_sec": float(args.wait),
                }
                intent = ActionIntent(
                    intent_id=f"cli-anchor-{uuid.uuid4().hex[:8]}",
                    domain="desktop",
                    operation="visual_rule",
                    target=str(args.hwnd),
                    params=act_params,
                )
                receipt = engine.execute(intent)
                print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
                return 0 if receipt.ok else 1
            if args.anchor_cmd == "read-roi":
                roi_tuple: tuple[int, int, int, int] | None = None
                if args.roi:
                    parts = [int(p.strip()) for p in args.roi.split(",")]
                    if len(parts) != 4:
                        parser.error("--roi must be 'x,y,w,h'")
                    roi_tuple = (parts[0], parts[1], parts[2], parts[3])
                res = engine.read_window_roi(args.hwnd, roi=roi_tuple, lang=args.lang)
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 0
            parser.error("Specify anchor subcommand: add, list, locate, act, or read-roi")

        if engine.kernel.commands.get(args.command) is not None:
            result = engine.kernel.commands.dispatch(args.command, remainder)
            return result if isinstance(result, int) else 0

    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
