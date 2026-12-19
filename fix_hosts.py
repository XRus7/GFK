#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fetch, verify and safely update GitHub entries in the Windows hosts file.

Safety properties:
* Requires an elevated token for the real system hosts file.
* Makes a timestamped backup beside hosts before every write.
* Only touches github.com / api.github.com / raw.githubusercontent.com.
* Never trusts a DNS answer until TLS + certificate + HTTP validation passes.
* Deterministic managed block -> repeated runs are idempotent.
"""

from __future__ import annotations

import argparse
import difflib
import ipaddress
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from common import (
    BOOTSTRAP_IPS,
    CORE_DOMAINS,
    HOSTS_PATH,
    MANAGED_DOMAINS,
    PUBLIC_DNS_SERVERS,
    backup_hosts_file,
    banner,
    build_hosts_text,
    current_user,
    dns_query_udp,
    encode_hosts_text,
    flush_dns_cache,
    ip_version,
    is_admin,
    is_public_ip,
    nslookup,
    order_candidates,
    parse_hosts_mappings,
    paths_equal,
    probe_host_ip,
    read_hosts_file,
    setup_stdio,
    write_hosts_atomic,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="验证并更新 GitHub 相关 hosts 记录")
    parser.add_argument(
        "--hosts-file",
        default=None,
        help="指定 hosts 文件。主要用于测试/离线备份恢复；默认使用系统 hosts",
    )
    parser.add_argument("--dry-run", action="store_true", help="只展示将要写入的内容，不修改 hosts，也不需要管理员")
    parser.add_argument("--timeout", type=float, default=6.0, help="单个候选 IP 的探测超时秒数，默认 6")
    return parser.parse_args()


def _admin_message(target: Path) -> None:
    script_dir = Path(__file__).resolve().parent
    ps1 = script_dir / "refresh_hosts.ps1"
    print("")
    print("[需要管理员权限] 当前用户 %s 没有修改 %s 的权限。" % (current_user(), target))
    print("原因: hosts 文件所在目录只允许 Administrators / SYSTEM 写入。")
    print("")
    print("推荐方式（会自动弹出 UAC，一键完成诊断 -> 修复 -> 验证）:")
    print('  powershell -NoProfile -ExecutionPolicy Bypass -File "%s"' % ps1)
    print("")
    print("或者先打开“以管理员身份运行”的 PowerShell，再执行:")
    print('  Set-Location -LiteralPath "%s"' % script_dir)
    print("  py -3 fix_hosts.py")
    print("")
    print("不想提权时，可以先运行无副作用预览:")
    print("  py -3 fix_hosts.py --dry-run")
    print("")


def _query_public_dns(
    domains: Sequence[str], timeout: float
) -> Tuple[Dict[Tuple[str, str], List[str]], int, int]:
    answers: Dict[Tuple[str, str], List[str]] = {}
    success = 0
    total = 0
    tasks = [
        (domain, qtype, server)
        for domain in domains
        for qtype in ("A", "AAAA")
        for server in PUBLIC_DNS_SERVERS
    ]
    total = len(tasks)
    with ThreadPoolExecutor(max_workers=min(12, max(1, total))) as executor:
        future_map = {
            executor.submit(dns_query_udp, server, domain, qtype, timeout, 1): (
                domain,
                qtype,
            )
            for domain, qtype, server in tasks
        }
        for future in as_completed(future_map):
            domain, qtype = future_map[future]
            try:
                ips, error = future.result()
            except Exception:
                ips, error = [], "未知错误"
            if error is None:
                success += 1
            bucket = answers.setdefault((domain, qtype), [])
            for ip in ips:
                if ip not in bucket:
                    bucket.append(ip)
    return answers, success, total


def _query_system_dns(
    domains: Sequence[str], timeout: float
) -> Tuple[Dict[Tuple[str, str], List[str]], List[str]]:
    answers: Dict[Tuple[str, str], List[str]] = {}
    timeouts: List[str] = []
    tasks = [(domain, "A") for domain in domains] + [(domain, "AAAA") for domain in domains]
    with ThreadPoolExecutor(max_workers=min(6, len(tasks))) as executor:
        future_map = {
            executor.submit(nslookup, domain, qtype, None, timeout): (domain, qtype)
            for domain, qtype in tasks
        }
        for future in as_completed(future_map):
            domain, qtype = future_map[future]
            try:
                result = future.result()
            except Exception:
                result = {}
            if result.get("timed_out"):
                timeouts.append(domain)
            answers[(domain, qtype)] = list(result.get("ips") or [])
    return answers, sorted(set(timeouts))


def _source_label(domain: str, ip: str, existing: Sequence[str]) -> str:
    if ip in existing:
        return "原 hosts"
    if ip in BOOTSTRAP_IPS.get(domain, ()):
        return "兜底"
    return "IPv6" if ip_version(ip) == 6 else "IPv4"


def _print_diff(old_text: str, new_text: str) -> None:
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    diff = list(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile="hosts (before)",
            tofile="hosts (after)",
            lineterm="",
            n=2,
        )
    )
    print("  将要写入的差异:")
    if not diff:
        print("    (无差异)")
        return
    for line in diff[:120]:
        print("    " + line)
    if len(diff) > 120:
        print("    ... 其余 %d 行省略" % (len(diff) - 120))


def main() -> int:
    setup_stdio()
    args = parse_args()
    target = Path(args.hosts_file).expanduser() if args.hosts_file else HOSTS_PATH
    system_target = paths_equal(target, HOSTS_PATH)
    admin = is_admin()

    banner("修复 GitHub hosts")
    print("目标 hosts: %s" % target)
    print("管理员权限: %s" % ("是" if admin else "否"))

    if not args.dry_run and system_target and not admin:
        _admin_message(target)
        return 2

    try:
        hosts_data = read_hosts_file(target)
    except Exception as exc:
        print("[失败] 无法读取 hosts: %s: %s" % (type(exc).__name__, exc))
        return 1
    old_text = str(hosts_data["text"])
    old_mappings = parse_hosts_mappings(old_text)
    print("当前 hosts: %d 字节；已有 GitHub 记录: %s" % (
        len(hosts_data["raw"]),  # type: ignore[arg-type]
        "、".join("%s(%d)" % (d, len(old_mappings.get(d, []))) for d in MANAGED_DOMAINS),
    ))
    if not hosts_data["exists"] and args.hosts_file and not system_target:
        print("[警告] 目标 hosts 文件不存在，将新建: %s" % target)
    print()

    print("[1/4] 拉取候选 IP（公共 DNS + 系统 nslookup + 官方兜底）")
    domains = list(MANAGED_DOMAINS)
    public_answers, public_ok, public_total = _query_public_dns(
        domains, timeout=min(3.0, max(1.5, args.timeout / 2))
    )
    system_answers, system_timeouts = _query_system_dns(
        domains, timeout=max(4.0, args.timeout + 2.0)
    )
    print("  公共 DNS 查询成功 %d/%d 次。" % (public_ok, public_total))
    if system_timeouts:
        print("  系统 nslookup 出现超时提示: %s" % "、".join(system_timeouts))
    print("  注意: DNS 结果只是候选，后面每个 IP 都必须通过 TLS 证书与 HTTP 验证。")
    print()

    print("[2/4] 逐个验证候选 IP（TCP 443 + TLS SNI/证书 + HTTP）")
    candidates_by_domain: Dict[str, List[str]] = {}
    for domain in domains:
        existing = list(old_mappings.get(domain, []))
        ipv4: List[str] = []
        ipv6: List[str] = []
        for source in (
            list(system_answers.get((domain, "A")) or []),
            list(public_answers.get((domain, "A")) or []),
            [ip for ip in BOOTSTRAP_IPS.get(domain, ()) if ip_version(ip) == 4],
        ):
            for ip in source:
                if ip not in ipv4:
                    ipv4.append(ip)
        for source in (
            list(system_answers.get((domain, "AAAA")) or []),
            list(public_answers.get((domain, "AAAA")) or []),
            [ip for ip in BOOTSTRAP_IPS.get(domain, ()) if ip_version(ip) == 6],
        ):
            for ip in source:
                if ip not in ipv6:
                    ipv6.append(ip)
        candidates_by_domain[domain] = order_candidates(existing, ipv4, ipv6)

    def choose(domain: str) -> Dict[str, object]:
        existing = list(old_mappings.get(domain, []))
        attempts: List[Dict[str, object]] = []
        chosen: Optional[Dict[str, object]] = None
        for ip in candidates_by_domain.get(domain, []):
            try:
                result = probe_host_ip(domain, ip, timeout=args.timeout)
            except Exception as exc:  # pragma: no cover - defensive
                result = {
                    "host": domain,
                    "ip": ip,
                    "tcp": False,
                    "tls": False,
                    "http": False,
                    "usable": False,
                    "status": None,
                    "error": "%s: %s" % (type(exc).__name__, exc),
                    "elapsed": 0.0,
                }
            attempts.append(result)
            if result.get("usable"):
                chosen = {
                    "ip": ip,
                    "source": _source_label(domain, ip, existing),
                    "status": result.get("status"),
                    "tls_version": result.get("tls_version"),
                    "elapsed": result.get("elapsed"),
                }
                break
        return {
            "domain": domain,
            "existing": existing,
            "attempts": attempts,
            "chosen": chosen,
        }

    choices: Dict[str, Dict[str, object]] = {}
    with ThreadPoolExecutor(max_workers=min(3, len(domains))) as executor:
        future_map = {executor.submit(choose, domain): domain for domain in domains}
        for future in as_completed(future_map):
            result = future.result()
            choices[str(result["domain"])] = result

    for domain in domains:
        info = choices[domain]
        chosen = info.get("chosen")
        attempts = list(info.get("attempts") or [])
        print("  %s" % domain)
        if chosen:
            print("    选中: %-39s 来源=%-8s HTTP=%s TLS=%s" % (
                chosen.get("ip"),
                chosen.get("source"),
                chosen.get("status"),
                chosen.get("tls_version") or "?",
            ))
        else:
            print("    未找到可用候选 IP。")
        failed = [item for item in attempts if not item.get("usable")]
        if failed:
            preview = []
            for item in failed[:4]:
                preview.append("%s (%s)" % (item.get("ip"), item.get("error") or "失败"))
            more = " 等 %d 个" % len(failed) if len(failed) > 4 else ""
            print("    失败候选: %s%s" % ("; ".join(preview), more))
    print()

    print("[3/4] 生成 hosts 变更并备份")
    new_mappings: List[Tuple[str, str]] = []
    fallback_domains: List[str] = []
    for domain in domains:
        chosen = choices[domain].get("chosen")
        if chosen:
            new_mappings.append((domain, str(chosen.get("ip"))))
        else:
            old = list(old_mappings.get(domain, []))
            if old:
                fallback_domains.append(domain)
                for ip in old:
                    new_mappings.append((domain, ip))
    if not new_mappings:
        print("  [失败] 没有任何通过验证的 GitHub IP，也没有可保留的旧映射；hosts 未修改。")
        print("  请检查网络、DNS 或设置一个可用的本地代理后重试。")
        return 3
    if fallback_domains:
        print("  [警告] 以下域名没有通过验证的新 IP，将保留旧 hosts 映射（可能不可用）:")
        for domain in fallback_domains:
            print("    - %s -> %s" % (
                domain,
                "、".join(old_mappings.get(domain, [])) or "未知",
            ))
    try:
        new_text = build_hosts_text(
            text=old_text,
            newline=str(hosts_data["newline"]),
            mappings=new_mappings,
            managed_domains=MANAGED_DOMAINS,
        )
    except Exception as exc:
        print("  [失败] 无法安全生成新的 hosts 内容: %s" % exc)
        return 1

    for domain, ip in new_mappings:
        if domain in fallback_domains:
            print("  %-32s -> %-39s [保留旧映射，未验证]" % (domain, ip))
        else:
            print("  %-32s -> %-39s" % (domain, ip))
    changed = new_text != old_text
    if not changed:
        print("  hosts 内容已是最新，无需修改（幂等）。")
        print()
        if args.dry_run:
            print("[DRY-RUN] 未写入 hosts。")
        return 0

    _print_diff(old_text, new_text)
    if args.dry_run:
        print()
        print("[DRY-RUN] 未写入 hosts；去掉 --dry-run 并以管理员身份运行即可应用。")
        return 0

    if system_target and not admin:
        _admin_message(target)
        return 2
    backup: Optional[Path] = None
    try:
        backup = backup_hosts_file(target)
    except Exception as exc:
        print("  [失败] 备份 hosts 失败，已中止修改: %s: %s" % (type(exc).__name__, exc))
        return 1
    if backup:
        print("  已备份原 hosts: %s" % backup)
    else:
        print("  目标 hosts 原本不存在，将新建。")

    try:
        data = encode_hosts_text(new_text, str(hosts_data["encoding"]))
        write_hosts_atomic(target, data)
    except PermissionError:
        print("  [失败] 没有权限写入 hosts。请使用管理员身份运行 refresh_hosts.ps1。")
        return 2
    except Exception as exc:
        print("  [失败] 写入 hosts 失败: %s: %s" % (type(exc).__name__, exc))
        if backup:
            print("  原文件已备份在: %s" % backup)
        return 1

    print("[4/4] 刷新 DNS 缓存并完成")
    if system_target:
        flushed, detail = flush_dns_cache()
        if flushed:
            print("  DNS 缓存已刷新（ipconfig /flushdns）。")
        else:
            print("  [警告] DNS 缓存刷新失败: %s" % detail)
    else:
        print("  使用自定义 hosts 文件，跳过系统 DNS 缓存刷新。")
    print("  hosts 已更新。")
    print("  建议下一步运行 verify.py 或 refresh_hosts.ps1 的验证阶段。")
    print("")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\n已中断。", file=sys.stderr)
        raise SystemExit(130)
