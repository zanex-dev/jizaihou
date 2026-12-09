"""五类无外网、无 GUI 的 Tier C 受控靶子，每类提供五档可复现扰动。"""

from __future__ import annotations

import sys
import time


TIER_C_SCENARIOS = (
    "burst_settle", "deep_compute_settle", "stdin_blocked_yield",
    "silent_stall_hang", "multiline_crash_traceback",
)


def _compute_seconds(perturbation: int, fast: bool) -> float:
    return (0.12 if fast else 1.2) + perturbation * (0.005 if fast else 0.1)


def build_target_spec(scenario: str, perturbation: int, *, fast: bool = False) -> dict:
    from pathlib import Path

    from .schema import SignalPhase

    if scenario not in TIER_C_SCENARIOS:
        raise ValueError("未知受控故障场景")
    if type(perturbation) is not int or perturbation not in range(5):
        raise ValueError("perturbation 必须是 0..4 的整数")
    phase = {
        "stdin_blocked_yield": SignalPhase.BLOCKED_YIELD,
        "silent_stall_hang": SignalPhase.STALLED_DRIFT,
    }.get(scenario, SignalPhase.SETTLED_DONE)
    # Keep the short recording budget independent of top-level package imports.
    argv = [sys.executable, "-S", "-u", str(Path(__file__).resolve()), scenario,
            "--perturbation", str(perturbation)]
    if fast:
        argv.append("--fast")
    return {
        "argv": argv, "expected_phase": phase,
        # The recorder's deadline includes process creation and cold stdlib imports.
        "timeout_sec": (0.5 + perturbation * 0.005 if fast else 3.0 + perturbation * 0.1)
        if scenario in {"stdin_blocked_yield", "silent_stall_hang"} else (2.0 if fast else 10.0),
        # 窗口以靶子开始执行为原点，含义为预设计算区间。
        "deep_compute_windows": ((0, round(_compute_seconds(perturbation, fast) * 1000)),)
        if scenario == "deep_compute_settle" else (),
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if (len(args) in (3, 4) and args[0] in TIER_C_SCENARIOS
            and args[1] == "--perturbation" and args[2] in ("0", "1", "2", "3", "4")
            and (len(args) == 3 or args[3] == "--fast")):
        scenario, perturbation, fast = args[0], int(args[2]), len(args) == 4
    else:
        import argparse

        parser = argparse.ArgumentParser(description="运行一个 Tier C 受控故障靶子")
        parser.add_argument("scenario", choices=TIER_C_SCENARIOS)
        parser.add_argument("--perturbation", type=int, choices=range(5), default=0)
        parser.add_argument("--fast", action="store_true")
        options = parser.parse_args(args)
        scenario, perturbation, fast = options.scenario, options.perturbation, options.fast
    delay = 0.002 if fast else 0.05
    if scenario == "burst_settle":
        for index in range(5 + perturbation):
            print(f"progress[{perturbation}] {index}", end="\r", flush=True)
            time.sleep(delay)
        print(f"done items={5 + perturbation}", flush=True)
    elif scenario == "deep_compute_settle":
        print(f"compute:start seed={perturbation}", flush=True)
        deadline = time.perf_counter() + _compute_seconds(perturbation, fast)
        value = perturbation + 1
        while time.perf_counter() < deadline:
            value = (value * 1664525 + 1013904223) & 0xFFFFFFFF
        print(f"compute:done checksum={value}", flush=True)
    elif scenario == "stdin_blocked_yield":
        print(f"input required [{perturbation}]> ", end="", flush=True)
        answer = sys.stdin.readline()
        print(f"input {'accepted' if answer else 'closed'}", flush=True)
    elif scenario == "silent_stall_hang":
        print(f"waiting for unavailable resource [{perturbation}]", flush=True)
        while True:
            time.sleep(1)
    else:
        print(f"starting job [{perturbation}]", flush=True)

        def crash() -> None:
            raise RuntimeError(f"controlled failure perturbation={perturbation}")

        crash()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
