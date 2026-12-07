"""Acerola-Orion Star Panel UI plugin bridge for jizaihou (lazy tkinter import)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from jizaihou import __version__
from jizaihou.engine import JizaiEngine


class JizaiStarPanelPlugin:
    """Zero top-level tkinter/host-coupled UI plugin for the Star Panel."""

    TAB_ID = "jizai"
    TAB_TITLE = "🔥 自在法"
    version = __version__

    def __init__(self, *, home: str | Path | None = None) -> None:
        self._engine = JizaiEngine(home=home)

    @property
    def engine(self) -> JizaiEngine:
        return self._engine

    def get_badge_text(self) -> str:
        st = self._engine.status()
        audit_icon = "OK" if st["audit_ok"] else "WARN"
        return f"🔥 自在法 · {len(st['drivers'])}T · {audit_icon}"

    def build_console_viewmodel(self) -> dict[str, Any]:
        """Build a headless-testable snapshot for the real-time modifier console."""
        st = self._engine.status()
        live_slots = self._engine.list_live_slots()
        with self._engine._signal_lock:
            signal_ids = sorted(self._engine.signal_sessions)
        skills_raw = self._engine.compiler.list_skills(include_suspended=True)
        skills: list[dict[str, Any]] = []
        for skill in skills_raw:
            suspended = bool(self._engine.compiler.is_suspended(skill.skill_id))
            skills.append(
                {
                    "skill_id": skill.skill_id,
                    "name": skill.name,
                    "domain": skill.domain,
                    "trigger_pattern": skill.trigger_pattern,
                    "enabled": not suspended,
                    "suspended": suspended,
                    "status": "suspended" if suspended else "active",
                }
            )

        return {
            "banner": self._engine.render_pulse_banner(),
            "badge": self.get_badge_text(),
            "audit_ok": bool(st.get("audit_ok", False)),
            "audit_entries": int(st.get("audit_entries", 0)),
            "trainer_tables": int(st.get("trainer_tables", 0)),
            "drivers": list(st.get("drivers", [])),
            "slots": live_slots,
            "skills": skills,
            "signal": {"active_sessions": len(signal_ids), "session_ids": signal_ids, "read_only": True},
            "summary": {
                "skills_total": len(skills),
                "skills_active": sum(1 for item in skills if item["enabled"]),
                "slots_count": len(live_slots),
                "signal_sessions": len(signal_ids),
                "trainer_tables": int(st.get("trainer_tables", 0)),
            },
        }

    def toggle_skill(self, skill_id: str, *, enable: bool) -> dict[str, Any]:
        """Enable or suspend a compiled skill by ID."""
        if enable:
            skill = self._engine.compiler.enable_skill(skill_id)
        else:
            skill = self._engine.compiler.disable_skill(skill_id)
        if skill is None:
            return {
                "ok": False,
                "skill_id": skill_id,
                "enabled": False,
                "error": "skill_not_found",
            }
        suspended = bool(self._engine.compiler.is_suspended(skill.skill_id))
        return {
            "ok": True,
            "skill_id": skill.skill_id,
            "name": skill.name,
            "enabled": not suspended,
            "suspended": suspended,
        }

    def mount(self, panel: Any) -> dict[str, Any]:
        if hasattr(panel, "add_tab"):
            panel.add_tab(self.TAB_ID, self.TAB_TITLE, self._build_tab)
        if hasattr(panel, "set_badge"):
            panel.set_badge(self.TAB_ID, self.get_badge_text())
        return {
            "tab_id": self.TAB_ID,
            "tab_title": self.TAB_TITLE,
            "badge": self.get_badge_text(),
        }

    def _build_tab(self, parent: Any) -> Any:
        import tkinter as tk
        from tkinter import ttk

        frame = ttk.Frame(parent)
        banner_var = tk.StringVar(value=self._engine.render_pulse_banner())
        ttk.Label(frame, textvariable=banner_var).pack(anchor="w", padx=12, pady=(12, 6))

        toolbar = ttk.Frame(frame)
        toolbar.pack(fill="x", padx=12, pady=(0, 8))

        slots_tree = ttk.Treeview(
            frame,
            columns=("app_name", "pid", "transport", "status"),
            show="headings",
            height=5,
        )
        for col, title in (
            ("app_name", "App"),
            ("pid", "PID"),
            ("transport", "Transport"),
            ("status", "Status"),
        ):
            slots_tree.heading(col, text=title)
        slots_tree.pack(fill="both", expand=True, padx=12, pady=(0, 8))

        skills_tree = ttk.Treeview(
            frame,
            columns=("skill_id", "name", "domain", "status"),
            show="headings",
            height=6,
        )
        for col, title in (
            ("skill_id", "Skill ID"),
            ("name", "Name"),
            ("domain", "Domain"),
            ("status", "Status"),
        ):
            skills_tree.heading(col, text=title)
        skills_tree.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        def refresh() -> None:
            vm = self.build_console_viewmodel()
            banner_var.set(vm["banner"])
            for item_id in slots_tree.get_children():
                slots_tree.delete(item_id)
            for slot in vm["slots"]:
                slots_tree.insert(
                    "",
                    "end",
                    values=(
                        slot.get("app_name", ""),
                        slot.get("pid", ""),
                        slot.get("transport", ""),
                        slot.get("status", "active"),
                    ),
                )
            for item_id in skills_tree.get_children():
                skills_tree.delete(item_id)
            for sk in vm["skills"]:
                skills_tree.insert(
                    "",
                    "end",
                    iid=sk["skill_id"],
                    values=(sk["skill_id"], sk["name"], sk["domain"], sk["status"]),
                )

        def _toggle_selected(enable: bool) -> None:
            selection = skills_tree.selection()
            if not selection:
                return
            self.toggle_skill(selection[0], enable=enable)
            refresh()

        ttk.Button(toolbar, text="刷新", command=refresh).pack(side="left", padx=(0, 6))
        ttk.Button(
            toolbar, text="启用技能", command=lambda: _toggle_selected(True)
        ).pack(side="left", padx=(0, 6))
        ttk.Button(
            toolbar, text="暂停技能", command=lambda: _toggle_selected(False)
        ).pack(side="left")

        refresh()
        return frame

    def close(self) -> None:
        self._engine.close()


def create_plugin(**kwargs: Any) -> JizaiStarPanelPlugin:
    return JizaiStarPanelPlugin(**kwargs)
