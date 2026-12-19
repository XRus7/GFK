#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Repeated post-fix GitHub connectivity verification.

Each test uses the system resolver (so the hosts file is actually exercised),
performs a TLS handshake with certificate verification, and requests a known
GitHub path. Exits non-zero if any round fails.
"""

from __future__ import annotations

import argparse
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional, Sequence, Tuple

from common import (
    CORE_DOMAINS,
    TEST_PATHS,
    banner,
    effective_ips,
    ip_version,
    normalize_hostname,
    probe_host_ip,
    setup_stdio,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="连续多次验证 GitHub 连通性")
    parser.add_argument("--rounds", type=int, default=3, help="测试轮数，默认 3")
    parser.add_argument("--interval", type=float, default=2.0, help="轮次间隔秒数，默认 2")
    parser.add_argument("--timeout", type=float, default=8.0, help="单次探测超时秒数，默认 8")
    parser.add_argument(
        "--domains",
        default=",".join(CORE_DOMAINS),
        help="逗号分隔的验证域名，默认三个核心域名",
    )
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds 必须 >= 1")
    if args.interval < 0:
        parser.error("--interval 不能为负数")
    if args.timeout <= 0:
        parser.error("--timeout 必须大于 0")
    return args


def _domain_list(value: str) -> List[str]:
    domains: List[str] = []
    for part in value.split(","):
        item = normalize_hostname(part)
        if item and item not in domains:
            domains.append(item)
    return domains or list(CORE_DOMAINS)


def _failure_detail(result: Dict[str, object]) -> str:
    if not result.get("tcp"):
        return "解析/TCP 失败: %s" % (result.get("error") or "未知错误")
    if not result.get("tls"):
        return "TLS 失败: %s" % (result.get("error") or "未知错误")
    if not result.get("http"):
        return "HTTP 失败: %s" % (result.get("error") or "未知错误")
    return "HTTP %s（期望 2xx/3xx）" % result.get("status")


def verify_domain_once(domain: str, timeout: float) -> Dict[str, object]:
    started = time.monotonic()
    ips, resolve_error = effective_ips(domain)
    if resolve_error or not ips:
        return {
            "domain": domain,
            "ok": False,
            "ip": None,
            "status": None,
            "error": "系统解析失败: %s" % (resolve_error or "没有返回地址"),
            "elapsed": time.monotonic() - started,
            "attempts": [],
        }
    attempts: List[Dict[str, object]] = []
    for ip in ips:
        result = probe_host_ip(
            domain,
            ip,
            timeout=timeout,
            path=TEST_PATHS.get(domain, "/"),
            http_method="HEAD",
        )
        attempts.append(result)
        status = result.get("status")
        ok = bool(result.get("tls") and result.get("http") and isinstance(status, int) and 200 <= status < 400)
        if ok:
            return {
                "domain": domain,
                "ok": True,
                "ip": ip,
                "status": status,
                "error": "",
                "elapsed": time.monotonic() - started,
                "attempts": attempts,
            }
    last = attempts[-1] if attempts else {}
    return {
        "domain": domain,
        "ok": False,
        "ip": None,
        "status": last.get("status"),
        "error": _failure_detail(last) if last else "没有可测试的地址",
        "elapsed": time.monotonic() - started,
        "attempts": attempts,
    }


def _effective_preview(domains: Sequence[str]) -> None:
    print("当前系统解析结果（含 hosts）:")
    for domain in domains:
        ips, error = effective_ips(domain)
        if ips:
            print("  %-32s -> %s" % (domain, ", ".join(ips)))
        else:
            print("  %-32s -> 解析失败: %s" % (domain, error or "无地址"))
    print()


def main() -> int:
    setup_stdio()
    args = parse_args()
    domains = _domain_list(args.domains)

    banner("GitHub 连通性验证")
    print("轮数=%d，间隔=%.1fs，单次超时=%.1fs；TLS 证书校验已开启。" % (
        args.rounds,
        args.interval,
        args.timeout,
    ))
    print("说明: 每轮都会重新走系统解析（hosts + DNS），然后直接 TCP/TLS 到 GitHub，不经代理。")
    print()
    _effective_preview(domains)

    success_count: Dict[str, int] = {domain: 0 for domain in domains}
    latency_sum: Dict[str, float] = {domain: 0.0 for domain in domains}
    last_errors: Dict[str, str] = {}
    all_rounds_success = True

    for round_index in range(1, args.rounds + 1):
        print("[第 %d/%d 轮]" % (round_index, args.rounds))
        round_results: Dict[str, Dict[str, object]] = {}
        with ThreadPoolExecutor(max_workers=min(4, len(domains))) as executor:
            future_map = {
                executor.submit(verify_domain_once, domain, args.timeout): domain
                for domain in domains
            }
            for future in as_completed(future_map):
                domain = future_map[future]
                try:
                    result = future.result()
                except Exception as exc:  # pragma: no cover - defensive
                    result = {
                        "domain": domain,
                        "ok": False,
                        "ip": None,
                        "status": None,
                        "error": "%s: %s" % (type(exc).__name__, exc),
                        "elapsed": 0.0,
                        "attempts": [],
                    }
                round_results[domain] = result
        for domain in domains:
            result = round_results[domain]
            if result.get("ok"):
                success_count[domain] += 1
                latency_sum[domain] += float(result.get("elapsed") or 0.0)
                ip = str(result.get("ip"))
                version = "IPv6" if ip_version(ip) == 6 else "IPv4"
                print("  %-32s OK   HTTP %-3s %s %-39s %.2fs" % (
                    domain,
                    result.get("status"),
                    version,
                    ip,
                    float(result.get("elapsed") or 0.0),
                ))
            else:
                all_rounds_success = False
                last_errors[domain] = str(result.get("error") or "未知错误")
                print("  %-32s FAIL %s" % (domain, last_errors[domain]))
        print()
        if round_index < args.rounds and args.interval > 0:
            time.sleep(args.interval)

    print("[验证汇总]")
    for domain in domains:
        count = success_count[domain]
        average = latency_sum[domain] / count if count else 0.0
        state = "通过" if count == args.rounds else "失败"
        print("  %-32s %d/%d 成功，平均 %.2fs  %s%s" % (
            domain,
            count,
            args.rounds,
            average,
            state,
            ("；最后错误: %s" % last_errors[domain]) if domain in last_errors else "",
        ))
    print()
    if all_rounds_success:
        print("总结果: 通过。所有域名在全部轮次均可用。")
        return 0
    print("总结果: 未通过。")
    print("排查建议:")
    print("  1. 确认 hosts 中 raw.githubusercontent.com 是否已切到 IPv6（若 IPv4 被 TLS 重置）。")
    print("  2. 执行 ipconfig /flushdns，并重启浏览器/终端后再试。")
    print("  3. 运行 py -3 fix_hosts.py --dry-run 检查选中的 IP；必要时重新以管理员运行。")
    print("  4. 如果本机没有可用的 IPv6，且 raw 的 IPv4 被 TLS 重置，hosts 无法绕过，请配置代理/VPN。")
    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\n已中断。", file=sys.stderr)
        raise SystemExit(130)
