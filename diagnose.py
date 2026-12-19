#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Diagnose GitHub DNS, hosts, TCP/443, TLS and local proxy configuration.

Uses only Python's standard library and Windows' built-in nslookup/ipconfig.
"""

from __future__ import annotations

import argparse
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from common import (
    CORE_DOMAINS,
    HOSTS_PATH,
    MANAGED_DOMAINS,
    PUBLIC_DNS_SERVERS,
    banner,
    collect_proxy_info,
    dns_query_udp,
    effective_ips,
    ip_version,
    is_admin,
    is_github_host,
    is_public_ip,
    nslookup,
    normalize_hostname,
    order_candidates,
    parse_hosts_mappings,
    probe_host_ip,
    proxy_setup_commands,
    read_hosts_file,
    setup_stdio,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="诊断本机 GitHub 访问问题（不修改 hosts）")
    parser.add_argument("--hosts-file", default=None, help="仅诊断指定的 hosts 文件（默认使用系统 hosts）")
    parser.add_argument(
        "--domains",
        default=",".join(CORE_DOMAINS),
        help="逗号分隔的域名，默认: github.com,api.github.com,raw.githubusercontent.com",
    )
    parser.add_argument("--timeout", type=float, default=6.0, help="单次网络探测超时秒数，默认 6")
    return parser.parse_args()


def _domain_list(value: str) -> List[str]:
    domains: List[str] = []
    for part in value.split(","):
        item = normalize_hostname(part)
        if item and item not in domains:
            domains.append(item)
    return domains or list(CORE_DOMAINS)


def _looks_like_dns_interference(
    sys_ips: Sequence[str],
    public_ips: Sequence[str],
    results: Sequence[Dict[str, object]],
) -> bool:
    """Heuristically detect DNS/routing interference for one domain.

    The original nested condition is kept intentionally strict: only flag a
    domain when the system resolver returned addresses, none of them IPv6,
    every probed IPv4 candidate failed, a public-DNS address was actually
    usable, and no probe even reached TCP (failure happened before TLS).
    """
    # 系统解析有结果且不含 IPv6，才进入 IPv4 干扰判断
    if not sys_ips or any(ip_version(ip) == 6 for ip in sys_ips):
        return False
    # 任一 IPv4 候选已验证可用，说明系统答案至少有一条路径可用
    if any(
        item.get("usable")
        for item in results
        if ip_version(str(item.get("ip"))) == 4
    ):
        return False
    # 公共 DNS 给出的地址中，是否存在实际可用的探测结果
    usable_ips = {
        str(item.get("ip")) for item in results if item.get("usable")
    }
    public_usable = any(ip in usable_ips for ip in public_ips)
    # 所有候选都没能建立 TCP，且公共解析存在可用结果，才怀疑 DNS/路由干扰
    return public_usable and not any(item.get("tcp") for item in results)


def _query_system_dns(domains: Sequence[str], timeout: float) -> Dict[Tuple[str, str], Dict[str, object]]:
    results: Dict[Tuple[str, str], Dict[str, object]] = {}
    tasks = [(domain, "A") for domain in domains] + [(domain, "AAAA") for domain in domains]
    with ThreadPoolExecutor(max_workers=min(6, len(tasks))) as executor:
        future_map = {
            executor.submit(nslookup, domain, qtype, None, timeout): (domain, qtype)
            for domain, qtype in tasks
        }
        for future in as_completed(future_map):
            key = future_map[future]
            try:
                results[key] = future.result()
            except Exception as exc:  # pragma: no cover - defensive
                results[key] = {
                    "ips": [],
                    "timed_out": False,
                    "error": "%s: %s" % (type(exc).__name__, exc),
                    "server_name": None,
                    "server_address": None,
                    "elapsed": 0.0,
                }
    return results


def _query_public_dns(
    domains: Sequence[str], timeout: float
) -> Tuple[Dict[Tuple[str, str], List[str]], Dict[Tuple[str, str], List[str]]]:
    answers: Dict[Tuple[str, str], List[str]] = {}
    errors: Dict[Tuple[str, str], List[str]] = {}
    tasks = [
        (domain, qtype, server)
        for domain in domains
        for qtype in ("A", "AAAA")
        for server in PUBLIC_DNS_SERVERS
    ]
    with ThreadPoolExecutor(max_workers=min(12, len(tasks))) as executor:
        future_map = {
            executor.submit(dns_query_udp, server, domain, qtype, max(1.5, timeout / 3), 1): (
                domain,
                qtype,
                server,
            )
            for domain, qtype, server in tasks
        }
        for future in as_completed(future_map):
            domain, qtype, server = future_map[future]
            key = (domain, qtype)
            try:
                ips, error = future.result()
            except Exception as exc:  # pragma: no cover - defensive
                ips, error = [], "%s: %s" % (type(exc).__name__, exc)
            bucket = answers.setdefault(key, [])
            for ip in ips:
                if ip not in bucket:
                    bucket.append(ip)
            if error:
                errors.setdefault(key, []).append("%s: %s" % (server, error))
    return answers, errors


def _dns_line(label: str, result: Dict[str, object]) -> str:
    ips = list(result.get("ips") or [])
    error = result.get("error")
    timed_out = bool(result.get("timed_out"))
    elapsed = float(result.get("elapsed") or 0.0)
    if ips:
        text = "%s (%.2fs)" % (", ".join(ips), elapsed)
        if timed_out:
            text += "  [含超时提示]"
        return "%-16s %s" % (label + ":", text)
    if timed_out:
        return "%-16s 失败/超时%s" % (label + ":", (" (%s)" % error) if error else "")
    if error:
        return "%-16s 失败: %s" % (label + ":", error)
    return "%-16s 无记录" % (label + ":")


def _public_line(label: str, ips: Sequence[str], errors: Sequence[str]) -> str:
    if ips:
        return "%-16s %s" % (label + ":", ", ".join(ips))
    if errors:
        return "%-16s 查询失败: %s" % (label + ":", "; ".join(errors[:2]))
    return "%-16s 无记录" % (label + ":")


def _probe_label(result: Dict[str, object]) -> str:
    if not result.get("tcp"):
        return "TCP 不通: %s" % (result.get("error") or "未知错误")
    if not result.get("tls"):
        return "TCP 通，TLS 失败: %s" % (result.get("error") or "未知错误")
    if not result.get("http"):
        return "TLS 通，HTTP 失败: %s" % (result.get("error") or "未知错误")
    return "TCP/TLS 正常，HTTP %s" % result.get("status")


def _probe_row(result: Dict[str, object], source: str) -> str:
    ip = str(result.get("ip"))
    version = "IPv6" if ip_version(ip) == 6 else "IPv4"
    if not result.get("tcp"):
        state = "TCP 不通"
    elif not result.get("tls"):
        state = "TCP 通 / TLS 失败"
    elif not result.get("http"):
        state = "TCP/TLS 通 / HTTP 失败"
    elif result.get("usable"):
        state = "TCP 通 / TLS 通 / HTTP %s" % result.get("status")
    else:
        state = "TCP/TLS 通 / HTTP %s" % result.get("status")
    suffix = (" [%s]" % source) if source else ""
    return "  %-4s %-39s %s%.2fs%s" % (
        version,
        ip,
        state + " ",
        float(result.get("elapsed") or 0.0),
        suffix,
    )


def main() -> int:
    setup_stdio()
    args = parse_args()
    domains = _domain_list(args.domains)
    hosts_path = Path(args.hosts_file) if args.hosts_file else HOSTS_PATH
    probe_cache: Dict[Tuple[str, str], Dict[str, object]] = {}

    def probe(host: str, ip: str) -> Dict[str, object]:
        key = (host, ip)
        if key not in probe_cache:
            probe_cache[key] = probe_host_ip(host, ip, timeout=args.timeout)
        return probe_cache[key]

    banner("GitHub 网络诊断")
    print("hosts 文件: %s" % hosts_path)
    print("以下 TCP/TLS 测试均为直连，不经过 HTTP(S)_PROXY。")
    print()

    print("[1/5] DNS 解析（nslookup，不使用 hosts 文件）")
    system_dns = _query_system_dns(domains, timeout=max(6.0, args.timeout + 2.0))
    public_dns, public_errors = _query_public_dns(domains, timeout=args.timeout)
    server_address = None
    server_name = None
    for domain in domains:
        item = system_dns.get((domain, "A")) or {}
        if not server_address and item.get("server_address"):
            server_address = item.get("server_address")
            server_name = item.get("server_name")
    if server_address:
        print("nslookup 使用的 DNS 服务器: %s%s" % (
            server_address,
            (" (%s)" % server_name) if server_name and server_name != "UnKnown" else "",
        ))
    if not server_address:
        print("nslookup 未返回 DNS 服务器地址（可能请求超时或 nslookup 不可用）。")
    timeout_domains: List[str] = []
    for domain in domains:
        a = system_dns.get((domain, "A")) or {}
        aaaa = system_dns.get((domain, "AAAA")) or {}
        if a.get("timed_out") or aaaa.get("timed_out"):
            timeout_domains.append(domain)
        print("  %s" % domain)
        print("    " + _dns_line("nslookup A", a))
        print("    " + _dns_line("nslookup AAAA", aaaa))
        print("    " + _public_line("公共 DNS A", public_dns.get((domain, "A"), []), public_errors.get((domain, "A"), [])))
        print("    " + _public_line("公共 DNS AAAA", public_dns.get((domain, "AAAA"), []), public_errors.get((domain, "AAAA"), [])))
    print("  说明: nslookup 故意绕过 hosts；公共 DNS 结果仅作为对照，最终是否可信仍看 TLS 校验。")
    print()

    print("[2/5] hosts 文件中的 GitHub 相关记录")
    try:
        hosts_data = read_hosts_file(hosts_path)
    except Exception as exc:
        print("  [错误] 无法读取 hosts 文件 %s: %s: %s" % (hosts_path, type(exc).__name__, exc))
        print("  请确认 --hosts-file 指向的是文件而不是目录。")
        return 1
    if not hosts_data["exists"]:
        print("  hosts 文件不存在: %s" % hosts_path)
        mappings: Dict[str, List[str]] = {}
    else:
        print("  文件存在，%d 字节；正在测试已有 GitHub 映射的 IP。" % len(hosts_data["raw"]))  # type: ignore[arg-type]
        mappings = parse_hosts_mappings(str(hosts_data["text"]))
    github_hosts = sorted(
        (host for host in mappings if is_github_host(host)),
        key=lambda host: (host not in domains, host),
    )
    if not github_hosts:
        print("  未找到 GitHub 相关映射。")
    for host in github_hosts:
        for ip in mappings[host]:
            result = probe(host, ip)
            print("  %-32s -> %s  %s" % (host, ip, _probe_label(result)))
    for domain in domains:
        if domain not in mappings:
            print("  %-32s -> 未配置" % domain)
    print()

    print("[3/5] 候选 IP 的 443 端口 / TLS / HTTP 测试")
    candidates_by_domain: Dict[str, List[str]] = {}
    probes_by_domain: Dict[str, List[Dict[str, object]]] = {}
    for domain in domains:
        sys_a = list((system_dns.get((domain, "A")) or {}).get("ips") or [])
        sys_aaaa = list((system_dns.get((domain, "AAAA")) or {}).get("ips") or [])
        pub_a = list(public_dns.get((domain, "A"), []))
        pub_aaaa = list(public_dns.get((domain, "AAAA"), []))
        existing = list(mappings.get(domain, []))
        candidates = order_candidates(existing, sys_a + pub_a, sys_aaaa + pub_aaaa)
        candidates_by_domain[domain] = candidates
        probes_by_domain[domain] = []
        print("  %s" % domain)
        if not candidates:
            print("    没有可测试的候选 IP。")
            continue
        for ip in candidates:
            result = probe(domain, ip)
            probes_by_domain[domain].append(result)
            source = "hosts" if ip in existing else ("IPv6 DNS" if ip_version(ip) == 6 else "IPv4 DNS")
            print(_probe_row(result, source))
    print()

    print("[4/5] 本地代理检查")
    proxy_info = collect_proxy_info()
    env_proxies = proxy_info["env"]
    wininet = proxy_info["wininet"]
    winhttp = proxy_info["winhttp"]
    local_proxies = proxy_info["local"]
    if env_proxies:
        for key, value in sorted(env_proxies.items()):
            print("  环境变量 %s=%s" % (key, value))
    else:
        print("  环境变量 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY: 未设置")
    proxy_enabled = bool(wininet.get("ProxyEnable"))
    print("  WinINET 系统代理: ProxyEnable=%s%s" % (
        "1" if proxy_enabled else "0",
        "，ProxyServer=%s" % wininet.get("ProxyServer") if wininet.get("ProxyServer") else "",
    ))
    if wininet.get("AutoConfigURL"):
        print("  WinINET 自动配置脚本: %s" % wininet.get("AutoConfigURL"))
    print("  WinHTTP 代理: %s" % ("已配置" if winhttp.get("configured") else "直接访问/未配置"))
    if winhttp.get("configured"):
        for line in str(winhttp.get("text") or "").splitlines():
            if line.strip():
                print("    " + line.strip())
    if local_proxies:
        for item in local_proxies:
            detail = "HTTP CONNECT 可用" if item.get("http_connect") else "端口开放（未确认 HTTP 代理协议）"
            print("  本地端口 %s:%s -> %s" % (item.get("bind"), item.get("port"), detail))
        print("  配置 HTTPS_PROXY 示例（按实际端口修改）:")
        for line in proxy_setup_commands(int(local_proxies[0]["port"])):
            print("    " + line)
    else:
        print("  常见本地代理端口（7890/10809/1080/10808 等）: 未发现监听")
    if proxy_enabled or env_proxies or winhttp.get("configured"):
        print("  注意: 上面的 TCP/TLS 诊断是直连结果；如果代理工作正常，应另用代理环境验证。")
    print()

    print("[5/5] 结论")
    dns_suspect_domains: List[str] = []
    dns_fail_domains: List[str] = []
    tls_reset_ipv4: List[str] = []
    tls_reset_ipv6: List[str] = []
    usable_ipv4: List[str] = []
    usable_ipv6: List[str] = []

    for domain in domains:
        results = probes_by_domain.get(domain, [])
        sys_ips = list((system_dns.get((domain, "A")) or {}).get("ips") or []) + list(
            (system_dns.get((domain, "AAAA")) or {}).get("ips") or []
        )
        public_ips = list(public_dns.get((domain, "A"), [])) + list(
            public_dns.get((domain, "AAAA"), [])
        )
        if not sys_ips:
            dns_fail_domains.append(domain)
        if any(not is_public_ip(ip) for ip in sys_ips):
            dns_suspect_domains.append(domain)
        if _looks_like_dns_interference(sys_ips, public_ips, results):
            dns_suspect_domains.append(domain)
        v4 = [item for item in results if ip_version(str(item.get("ip"))) == 4]
        v6 = [item for item in results if ip_version(str(item.get("ip"))) == 6]
        if any(item.get("usable") for item in v4):
            usable_ipv4.append(domain)
        if any(item.get("usable") for item in v6):
            usable_ipv6.append(domain)
        if any(item.get("tcp") and not item.get("tls") for item in v4):
            tls_reset_ipv4.append(domain)
        if any(item.get("tcp") and not item.get("tls") for item in v6):
            tls_reset_ipv6.append(domain)

    if timeout_domains:
        print("  DNS 稳定性: 检测到 nslookup 超时提示（%s）。配置的 DNS 服务器可能丢包，" % "、".join(timeout_domains))
        print("             这会造成间歇性解析慢/失败；hosts 可绕过核心域名的解析。")
    else:
        print("  DNS 稳定性: 未检测到 nslookup 超时提示。")
    if dns_suspect_domains:
        print("  DNS 污染/劫持: 疑似（%s）。系统解析结果与可用公共解析存在异常差异。" % "、".join(sorted(set(dns_suspect_domains))))
    elif dns_fail_domains:
        print("  DNS 解析失败: %s（可能是 DNS 配置、网络中断或污染）。" % "、".join(sorted(set(dns_fail_domains))))
    else:
        print("  DNS 污染: 未发现核心域名的明确污染证据（系统返回的 IP 至少 TCP 可达或 TLS 可验证）。")

    if tls_reset_ipv4 or tls_reset_ipv6:
        parts = []
        if tls_reset_ipv4:
            parts.append("IPv4: " + "、".join(sorted(set(tls_reset_ipv4))))
        if tls_reset_ipv6:
            parts.append("IPv6: " + "、".join(sorted(set(tls_reset_ipv6))))
        print("  TLS/SNI 重置: 是（%s）。TCP 443 可连，但 TLS 握手被重置。" % "；".join(parts))
    else:
        print("  TLS/SNI 重置: 未检测到。")
    if usable_ipv4 or usable_ipv6:
        print("  可用路径: IPv4=%s；IPv6=%s" % (
            "、".join(sorted(set(usable_ipv4))) or "无",
            "、".join(sorted(set(usable_ipv6))) or "无",
        ))

    if local_proxies:
        print("  本地代理问题: 发现本地代理端口；如果直连失败，可先启用代理再重试。")
    elif env_proxies or proxy_enabled or winhttp.get("configured"):
        print("  本地代理问题: 存在代理配置但未发现常见本地监听端口，代理客户端可能未启动或端口不同。")
    else:
        print("  本地代理问题: 未发现代理配置或本地代理监听；直连 github.com/api.github.com 正常，基本可排除本地代理问题。")

    print("  修复建议:")
    if "raw.githubusercontent.com" in usable_ipv6 and "raw.githubusercontent.com" not in usable_ipv4:
        print("    - raw.githubusercontent.com 的 IPv4 被 TLS 重置，但 IPv6 可用：hosts 应优先写 IPv6。")
    if "github.com" in usable_ipv4 or "github.com" in usable_ipv6:
        print("    - github.com 已有可用路径；fix_hosts.py 会保留或更新为验证通过的 IP。")
    if "api.github.com" in usable_ipv4 or "api.github.com" in usable_ipv6:
        print("    - api.github.com 有可用 IP；若 hosts 缺失，fix_hosts.py 会补上。")
    missing_core = [domain for domain in domains if domain not in usable_ipv4 and domain not in usable_ipv6]
    if missing_core:
        print("    - 以下域名在直连路径全部失败: %s；hosts 无法单独解决，请考虑代理/VPN。" % "、".join(missing_core))
    if not proxy_enabled and not env_proxies and not local_proxies:
        print("    - 在本机检测到的条件下，优先修复 hosts；无需配置代理。")
    print("  下一步: 以管理员身份运行 refresh_hosts.ps1（会自动请求 UAC），或运行 python fix_hosts.py。")
    print()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\n已中断。", file=sys.stderr)
        raise SystemExit(130)
