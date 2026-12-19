#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""One-command orchestrator: diagnose -> fix hosts -> verify.

Run this from an elevated terminal (or use refresh_hosts.ps1, which requests
UAC automatically).
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path
from typing import Dict, NamedTuple, Sequence

from common import banner, is_admin, setup_stdio


class StepResult(NamedTuple):
    """Result of one subprocess step.

    ``execution_error`` marks failures to launch the step itself, which must
    still fail the run even in --dry-run mode.
    """

    code: int
    execution_error: bool = False


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="GitHub 修复工具箱总入口：诊断 -> 修复 -> 验证")
    parser.add_argument("--dry-run", action="store_true", help="只预览修复内容，不写 hosts")
    parser.add_argument("--skip-diagnose", action="store_true", help="跳过诊断")
    parser.add_argument("--skip-fix", action="store_true", help="跳过修复")
    parser.add_argument("--skip-verify", action="store_true", help="跳过验证")
    parser.add_argument("--rounds", type=int, default=3, help="验证轮数，默认 3")
    parser.add_argument("--interval", type=float, default=2.0, help="验证轮次间隔秒数，默认 2")
    parser.add_argument("--timeout", type=float, default=8.0, help="单次探测超时秒数，默认 8")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds 必须 >= 1")
    if args.interval < 0:
        parser.error("--interval 不能为负数")
    if args.timeout <= 0:
        parser.error("--timeout 必须大于 0")
    return args


def _run_step(title: str, command: Sequence[str]) -> StepResult:
    print()
    print("=" * 72)
    print("  %s" % title)
    print("=" * 72)
    try:
        completed = subprocess.run(list(command))
        return StepResult(int(completed.returncode), False)
    except FileNotFoundError as exc:
        print("[失败] 找不到命令或脚本: %s" % exc)
        return StepResult(1, True)
    except KeyboardInterrupt:
        raise
    except Exception as exc:
        print("[失败] 启动步骤失败: %s: %s" % (type(exc).__name__, exc))
        return StepResult(1, True)


def main() -> int:
    setup_stdio()
    args = parse_args()
    script_dir = Path(__file__).resolve().parent
    diagnose_script = script_dir / "diagnose.py"
    fix_script = script_dir / "fix_hosts.py"
    verify_script = script_dir / "verify.py"

    for script in (diagnose_script, fix_script, verify_script):
        if not script.is_file():
            print("[失败] 缺少脚本或路径不是文件: %s" % script)
            return 1

    banner("GitHub 修复工具箱 | 诊断 -> 修复 -> 验证")
    if not is_admin() and not args.dry_run:
        print("[提示] 当前终端不是管理员。诊断和验证会继续，但 fix_hosts.py 无法修改系统 hosts。")
        print('       请使用 powershell -ExecutionPolicy Bypass -File "%s" 一键提权。' % (
            script_dir / "refresh_hosts.ps1",
        ))
    if args.dry_run:
        print("[DRY-RUN] 本轮不会写入 hosts；验证会按当前 hosts 状态运行。")

    python = sys.executable
    codes: Dict[str, StepResult] = {}

    if not args.skip_diagnose:
        codes["诊断"] = _run_step(
            "步骤 1/3: 诊断",
            [python, "-u", str(diagnose_script), "--timeout", str(args.timeout)],
        )

    if not args.skip_fix:
        fix_cmd = [python, "-u", str(fix_script), "--timeout", str(args.timeout)]
        if args.dry_run:
            fix_cmd.append("--dry-run")
        codes["修复"] = _run_step("步骤 2/3: 修复 hosts", fix_cmd)

    if not args.skip_verify:
        codes["验证"] = _run_step(
            "步骤 3/3: 验证",
            [
                python,
                "-u",
                str(verify_script),
                "--rounds",
                str(args.rounds),
                "--interval",
                str(args.interval),
                "--timeout",
                str(args.timeout),
            ],
        )

    print()
    print("=" * 72)
    print("  执行汇总")
    print("=" * 72)
    for name, result in codes.items():
        suffix = "（步骤执行异常）" if result.execution_error else ""
        print("  %-6s 退出码=%s%s" % (name, result.code, suffix))
    print()

    fix_result = codes.get("修复")
    verify_result = codes.get("验证")
    dry_run_verify_failed = bool(
        args.dry_run
        and verify_result is not None
        and verify_result.code != 0
        and not verify_result.execution_error
    )
    if dry_run_verify_failed:
        print("[警告] dry-run 验证阶段未通过（网络不可用或目标站点不可达）。")
        print("        dry-run 不会写入 hosts，该验证失败不计入本次退出码。")
        print()

    final_code = 0
    if fix_result is not None and fix_result.code == 2:
        final_code = 2
    elif any(result.execution_error for result in codes.values()):
        final_code = 1
    elif args.dry_run:
        # In dry-run mode the hosts file is not written. A failed verification
        # only reflects the current network, so only failures from the other
        # steps affect the exit code.
        if any(
            name != "验证" and result.code != 0
            for name, result in codes.items()
        ):
            final_code = 1
    elif any(result.code != 0 for result in codes.values()):
        final_code = 1

    if final_code == 0:
        print("全部步骤完成。")
    elif final_code == 2:
        print("修复步骤需要管理员权限，hosts 尚未写入。")
        print("请运行下面这条命令（会自动弹出 UAC）：")
        print('  powershell -NoProfile -ExecutionPolicy Bypass -File "%s"' % (
            script_dir / "refresh_hosts.ps1",
        ))
    else:
        print("存在失败步骤，请查看上面的诊断与验证输出。")
    return final_code


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\n已中断。", file=sys.stderr)
        raise SystemExit(130)
