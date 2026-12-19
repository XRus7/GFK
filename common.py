#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Shared, standard-library-only helpers for github_fix_kit.

Design notes:
* Every candidate IP is verified with a real TLS handshake + certificate check
  for the target hostname before it is written to the hosts file.
* No third-party binaries or packages are used.
* Diagnostics and verification deliberately bypass HTTP(S)_PROXY so they test
  the actual direct path to GitHub.
"""

from __future__ import annotations

import ctypes
import ipaddress
import locale
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

APP_NAME = "github_fix_kit"
VERSION = "1.0.0"

# Default Windows hosts path. IT is derived from SystemRoot so the kit never
# hardcodes a machine-specific or non-ASCII directory.
HOSTS_PATH = (
    Path(os.environ.get("SystemRoot", r"C:\Windows"))
    / "System32"
    / "drivers"
    / "etc"
    / "hosts"
)


def ip_version(value: str) -> int:
    """Return 4 or 6 for a valid address, otherwise 0."""
    try:
        return ipaddress.ip_address(str(value).strip("[]")).version
    except ValueError:
        return 0

CORE_DOMAINS: Tuple[str, ...] = (
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
)

# Only these domains are ever modified by fix_hosts.py. Other GitHub subdomains
# are left to the system resolver, which keeps the hosts file small and safe.
MANAGED_DOMAINS: Tuple[str, ...] = CORE_DOMAINS

TEST_PATHS: Dict[str, str] = {
    "github.com": "/",
    "api.github.com": "/",
    "raw.githubusercontent.com": "/github/gitignore/main/README.md",
}

# Last-resort bootstrap addresses. They are still verified by TLS before use,
# so an outdated or blocked address can never be written to hosts.
BOOTSTRAP_IPS: Dict[str, Tuple[str, ...]] = {
    "github.com": (
        "20.205.243.166",
        "20.247.166.64",
        "140.82.112.3",
        "20.27.177.113",
    ),
    "api.github.com": (
        "20.205.243.168",
        "140.82.112.6",
    ),
    "raw.githubusercontent.com": (
        "2606:50c0:8000::154",
        "2606:50c0:8001::154",
        "2606:50c0:8002::154",
        "2606:50c0:8003::154",
        "185.199.108.133",
        "185.199.109.133",
        "185.199.110.133",
        "185.199.111.133",
    ),
}

PUBLIC_DNS_SERVERS: Tuple[str, ...] = ("223.5.5.5", "8.8.8.8", "1.1.1.1")
PROXY_PORTS: Tuple[int, ...] = (
    1080,
    1081,
    7890,
    7891,
    7897,
    7898,
    8080,
    8118,
    8888,
    8889,
    9050,
    9150,
    10808,
    10809,
    20171,
    20172,
)

BEGIN_MARKER = "# >>> github-fix-kit managed block >>>"
END_MARKER = "# <<< github-fix-kit managed block <<<"

MAX_A_CANDIDATES = 3
MAX_AAAA_CANDIDATES = 3

_SSL_CONTEXT: Optional[ssl.SSLContext] = None
_SSL_LOCK = threading.Lock()


# ---------------------------------------------------------------------------
# Basic process / text helpers
# ---------------------------------------------------------------------------


def setup_stdio() -> None:
    """Avoid UnicodeEncodeError on legacy Windows code pages."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass


def is_admin() -> bool:
    """Return True when the current process has an elevated Windows token."""
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def current_user() -> str:
    try:
        return os.environ.get("USERNAME") or os.environ.get("USER") or "unknown"
    except Exception:
        return "unknown"


def decode_bytes(data: bytes) -> str:
    """Decode output from Windows tools (which may be UTF-8 or GBK)."""
    if not data:
        return ""
    candidates = ["utf-8-sig", "gbk", "utf-8"]
    preferred = locale.getpreferredencoding(False)
    if preferred:
        candidates.append(preferred)
    if os.name == "nt":
        candidates.append("mbcs")
    candidates.extend(["latin-1", "utf-8"])
    seen = set()
    for encoding in candidates:
        if not encoding or encoding.lower() in seen:
            continue
        seen.add(encoding.lower())
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", errors="replace")


def run_command(args: Sequence[str], timeout: float = 15.0) -> Dict[str, object]:
    """Run a command without a console window and capture its combined text."""
    kwargs: Dict[str, object] = {}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        cp = subprocess.run(
            list(args),
            capture_output=True,
            timeout=timeout,
            **kwargs,
        )
        stdout = decode_bytes(cp.stdout)
        stderr = decode_bytes(cp.stderr)
        return {
            "returncode": cp.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "text": (stdout + "\n" + stderr).strip(),
            "error": None,
        }
    except FileNotFoundError:
        return {
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "text": "",
            "error": "命令不存在: %s" % args[0],
        }
    except subprocess.TimeoutExpired:
        return {
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "text": "",
            "error": "命令执行超时: %s" % args[0],
        }
    except Exception as exc:  # pragma: no cover - defensive
        return {
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "text": "",
            "error": "%s: %s" % (type(exc).__name__, exc),
        }


def _get_ssl_context() -> ssl.SSLContext:
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        with _SSL_LOCK:
            if _SSL_CONTEXT is None:
                _SSL_CONTEXT = ssl.create_default_context()
    return _SSL_CONTEXT


def describe_exception(exc: BaseException) -> str:
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "超时"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "证书校验失败: %s" % (getattr(exc, "verify_message", None) or exc)
    if isinstance(exc, ConnectionResetError) or getattr(exc, "winerror", None) == 10054:
        return "连接被重置 (WinError 10054)"
    if isinstance(exc, ConnectionRefusedError):
        return "连接被拒绝"
    if isinstance(exc, ssl.SSLError):
        return "TLS 错误: %s" % exc
    return "%s: %s" % (type(exc).__name__, exc)


# ---------------------------------------------------------------------------
# nslookup and lightweight DNS-over-UDP
# ---------------------------------------------------------------------------


def _parse_nslookup_ips(text: str, qtype: str) -> List[str]:
    """Extract addresses that appear after nslookup's Name: line."""
    match = re.search(r"(?im)^\s*Name:\s*", text)
    if not match:
        return []
    tail = text[match.start():]
    wanted_version = 6 if qtype.upper() == "AAAA" else 4
    ips: List[str] = []
    for line in tail.splitlines():
        m = re.match(r"(?i)\s*Address(?:es)?:\s*(.+?)\s*$", line)
        if not m:
            continue
        for token in m.group(1).split():
            token = token.strip("[]")
            try:
                ip = ipaddress.ip_address(token)
            except ValueError:
                continue
            if ip.version != wanted_version:
                continue
            value = str(ip)
            if value not in ips:
                ips.append(value)
    return ips


def nslookup(
    domain: str,
    qtype: str = "A",
    server: Optional[str] = None,
    timeout: float = 10.0,
) -> Dict[str, object]:
    """Run the system nslookup command (which does not read the hosts file)."""
    exe = "nslookup.exe" if os.name == "nt" else "nslookup"
    started = time.monotonic()
    args = [exe, "-type=%s" % qtype.upper(), domain]
    if server:
        args.append(server)
    result = run_command(args, timeout=timeout)
    text = str(result.get("text") or "")
    ips = _parse_nslookup_ips(text, qtype)
    lower = text.lower()
    timed_out = ("timed out" in lower) or ("超时" in text)
    name_found = bool(re.search(r"(?im)^\s*Name:\s*", text))

    server_name = None
    server_address = None
    sm = re.search(r"(?im)^\s*Server:\s*(.+?)\s*$", text)
    if sm:
        server_name = sm.group(1)
    name_match = re.search(r"(?im)^\s*Name:\s*", text)
    before_name = text[:name_match.start()] if name_match else text
    am = re.search(r"(?im)^\s*Address:\s*([0-9a-f:.]+)\s*$", before_name)
    if am:
        server_address = am.group(1)

    error = result.get("error")
    if error is None and not name_found:
        error = "nslookup 未返回 Name 记录"
    elif error is None and timed_out and not ips:
        error = "DNS 请求超时"
    return {
        "domain": domain,
        "qtype": qtype.upper(),
        "server": server,
        "ips": ips,
        "timed_out": timed_out,
        "server_name": server_name,
        "server_address": server_address,
        "elapsed": time.monotonic() - started,
        "error": error,
        "raw": text,
    }


def _encode_dns_name(name: str) -> bytes:
    labels: List[bytes] = []
    for label in name.rstrip(".").split("."):
        encoded = label.encode("idna")
        if not encoded or len(encoded) > 63:
            raise ValueError("invalid DNS label: %r" % label)
        labels.append(bytes([len(encoded)]) + encoded)
    return b"".join(labels) + b"\x00"


def _decode_dns_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    end_offset = offset
    jumped = False
    jumps = 0
    while True:
        if offset >= len(data):
            raise ValueError("DNS name exceeds packet")
        length = data[offset]
        if length == 0:
            offset += 1
            if not jumped:
                end_offset = offset
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated DNS pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end_offset = offset + 2
                jumped = True
            offset = pointer
            jumps += 1
            if jumps > 20:
                raise ValueError("DNS pointer loop")
            continue
        offset += 1
        if offset + length > len(data):
            raise ValueError("truncated DNS label")
        labels.append(data[offset : offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), end_offset


def _parse_dns_packet(data: bytes, qtype: int, expected_id: int) -> Tuple[List[str], bool]:
    if len(data) < 12:
        raise ValueError("DNS response is too short")
    tid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", data[:12])
    if tid != expected_id:
        raise ValueError("DNS transaction ID mismatch")
    if not (flags & 0x8000):
        raise ValueError("not a DNS response")
    rcode = flags & 0x000F
    if rcode:
        raise ValueError("DNS rcode=%d" % rcode)
    truncated = bool(flags & 0x0200)
    offset = 12
    for _ in range(qdcount):
        _, offset = _decode_dns_name(data, offset)
        offset += 4
    answers: List[str] = []
    for _ in range(ancount):
        _, offset = _decode_dns_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        rdata = data[offset : offset + rdlength]
        offset += rdlength
        if rclass != 1 or rtype != qtype:
            continue
        if rtype == 1 and len(rdata) == 4:
            value = socket.inet_ntop(socket.AF_INET, rdata)
        elif rtype == 28 and len(rdata) == 16:
            value = socket.inet_ntop(socket.AF_INET6, rdata)
        else:
            continue
        if value not in answers:
            answers.append(value)
    return answers, truncated


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks: List[bytes] = []
    remaining = count
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ValueError("DNS TCP connection closed early")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _dns_query_tcp(server: str, packet: bytes, qtype: int, expected_id: int, timeout: float) -> List[str]:
    family = socket.AF_INET6 if ipaddress.ip_address(server).version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((server, 53))
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        header = _recv_exact(sock, 2)
        length = struct.unpack("!H", header)[0]
        data = _recv_exact(sock, length)
    finally:
        sock.close()
    answers, _ = _parse_dns_packet(data, qtype, expected_id)
    return answers


def dns_query_udp(
    server: str,
    name: str,
    qtype: str = "A",
    timeout: float = 2.0,
    retries: int = 1,
) -> Tuple[List[str], Optional[str]]:
    """Query A/AAAA from a public resolver using a small stdlib DNS client."""
    qtype_number = 1 if qtype.upper() == "A" else 28 if qtype.upper() == "AAAA" else None
    if qtype_number is None:
        return [], "仅支持 A / AAAA"
    try:
        family = socket.AF_INET6 if ipaddress.ip_address(server).version == 6 else socket.AF_INET
        transaction_id = int.from_bytes(os.urandom(2), "big")
        packet = (
            struct.pack("!HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0)
            + _encode_dns_name(name)
            + struct.pack("!HH", qtype_number, 1)
        )
    except Exception as exc:
        return [], "%s: %s" % (type(exc).__name__, exc)

    last_error: Optional[str] = None
    for _attempt in range(max(1, retries)):
        sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            sock.sendto(packet, (server, 53))
            deadline = time.monotonic() + timeout
            data = None
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise socket.timeout()
                sock.settimeout(remaining)
                candidate, _addr = sock.recvfrom(4096)
                if len(candidate) >= 2 and struct.unpack("!H", candidate[:2])[0] == transaction_id:
                    data = candidate
                    break
            if data is None:
                continue
            answers, truncated = _parse_dns_packet(data, qtype_number, transaction_id)
            if truncated and not answers:
                answers = _dns_query_tcp(server, packet, qtype_number, transaction_id, timeout)
            return answers, None
        except Exception as exc:
            last_error = describe_exception(exc)
        finally:
            sock.close()
    return [], last_error or "未知 DNS 错误"


# ---------------------------------------------------------------------------
# IP / TLS / HTTP probing
# ---------------------------------------------------------------------------


def is_public_ip(value: str) -> bool:
    try:
        return bool(ipaddress.ip_address(value).is_global)
    except ValueError:
        return False


def _certificate_cn(cert: Dict[str, object]) -> Optional[str]:
    try:
        for subject in cert.get("subject", ()):  # type: ignore[union-attr]
            for key, value in subject:
                if key == "commonName":
                    return value
    except Exception:
        pass
    return None


def probe_host_ip(
    host: str,
    ip: str,
    timeout: float = 6.0,
    path: Optional[str] = None,
    http_method: str = "HEAD",
) -> Dict[str, object]:
    """Test TCP + TLS (with SNI and certificate validation) + HTTP for an IP."""
    target_path = path or TEST_PATHS.get(host, "/")
    started = time.monotonic()
    result: Dict[str, object] = {
        "host": host,
        "ip": ip,
        "tcp": False,
        "tls": False,
        "http": False,
        "status": None,
        "usable": False,
        "stage": "connect",
        "error": "",
        "elapsed": 0.0,
        "tls_version": None,
        "cert_cn": None,
    }
    sock: Optional[socket.socket] = None
    tls_sock: Optional[ssl.SSLSocket] = None
    try:
        sock = socket.create_connection((ip, 443), timeout=timeout)
        result["tcp"] = True
        result["stage"] = "tls"
        tls_sock = _get_ssl_context().wrap_socket(sock, server_hostname=host)
        sock = None
        result["tls"] = True
        result["tls_version"] = tls_sock.version()
        result["cert_cn"] = _certificate_cn(tls_sock.getpeercert())
        result["stage"] = "http"
        request = (
            "%s %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "User-Agent: %s/%s\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ) % (http_method, target_path, host, APP_NAME, VERSION)
        tls_sock.sendall(request.encode("ascii"))
        data = tls_sock.recv(4096)
        if not data:
            raise ConnectionError("HTTP 响应为空")
        first_line = data.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        match = re.match(r"HTTP/\S+\s+(\d{3})", first_line)
        if not match:
            raise ValueError("无法解析 HTTP 状态行: %r" % first_line[:80])
        status = int(match.group(1))
        result["status"] = status
        result["http"] = True
        result["usable"] = 200 <= status < 500
        result["stage"] = "ok" if result["usable"] else "http"
        if not result["usable"]:
            result["error"] = "HTTP %d" % status
    except Exception as exc:
        result["error"] = describe_exception(exc)
    finally:
        for stream in (tls_sock, sock):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass
        result["elapsed"] = time.monotonic() - started
    return result


def effective_ips(host: str) -> Tuple[List[str], Optional[str]]:
    """Resolve a hostname the way applications do (respecting the hosts file)."""
    ips: List[str] = []
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except Exception as exc:
        return [], describe_exception(exc)
    for info in infos:
        try:
            value = info[4][0]
            ipaddress.ip_address(value)
        except (ValueError, IndexError):
            continue
        if value not in ips:
            ips.append(value)
    return ips, None


# ---------------------------------------------------------------------------
# Windows hosts file handling
# ---------------------------------------------------------------------------


def normalize_hostname(value: str) -> str:
    return value.strip().lower().rstrip(".")


def is_github_host(value: str) -> bool:
    host = normalize_hostname(value)
    return (
        host == "github.com"
        or host.endswith(".github.com")
        or host == "githubusercontent.com"
        or host.endswith(".githubusercontent.com")
        or host == "githubassets.com"
        or host.endswith(".githubassets.com")
        or host.endswith(".github.io")
    )


def parse_hosts_mappings(text: str) -> Dict[str, List[str]]:
    """Return active IP mappings, ignoring comments and malformed lines."""
    mappings: Dict[str, List[str]] = {}
    for line in text.splitlines():
        code = line.split("#", 1)[0]
        tokens = code.split()
        if len(tokens) < 2:
            continue
        try:
            ipaddress.ip_address(tokens[0])
        except ValueError:
            continue
        for token in tokens[1:]:
            host = normalize_hostname(token)
            if not host:
                continue
            bucket = mappings.setdefault(host, [])
            if tokens[0] not in bucket:
                bucket.append(tokens[0])
    return mappings


def read_hosts_file(path: Path) -> Dict[str, object]:
    """Read a hosts file while preserving its encoding and newline style."""
    path = Path(path)
    if path.exists() and path.is_dir():
        raise ValueError("hosts file path is a directory, not a file: %s" % path)
    if not path.exists():
        return {
            "exists": False,
            "raw": b"",
            "text": "",
            "encoding": "utf-8",
            "bom": False,
            "newline": "\r\n" if os.name == "nt" else "\n",
        }
    raw = path.read_bytes()
    bom = raw.startswith(b"\xef\xbb\xbf")
    text: Optional[str] = None
    encoding = "utf-8"
    if bom:
        try:
            text = raw.decode("utf-8-sig")
            encoding = "utf-8-sig"
        except UnicodeDecodeError:
            text = None
    if text is None:
        try:
            text = raw.decode("utf-8")
            encoding = "utf-8"
        except UnicodeDecodeError:
            encoding = "mbcs" if os.name == "nt" else "latin-1"
            text = raw.decode(encoding, errors="replace")
    if "\r\n" in text:
        newline = "\r\n"
    elif "\n" in text:
        newline = "\n"
    elif "\r" in text:
        newline = "\r"
    else:
        newline = "\r\n" if os.name == "nt" else "\n"
    return {
        "exists": True,
        "raw": raw,
        "text": text,
        "encoding": encoding,
        "bom": bom,
        "newline": newline,
    }


def encode_hosts_text(text: str, encoding: str) -> bytes:
    try:
        return text.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return text.encode(encoding, errors="replace")


def build_hosts_text(
    text: str,
    newline: str,
    mappings: Sequence[Tuple[str, str]],
    managed_domains: Sequence[str] = MANAGED_DOMAINS,
) -> str:
    """Remove old managed mappings/block and append a fresh managed block.

    Non-managed lines are preserved. The output is deterministic, which makes
    repeated runs idempotent.
    """
    managed = {normalize_hostname(domain) for domain in managed_domains}
    out: List[str] = []
    inside_block = False

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if stripped == BEGIN_MARKER:
            if inside_block:
                raise ValueError("hosts 中出现嵌套的 github-fix-kit 开始标记")
            inside_block = True
            continue
        if stripped == END_MARKER:
            if not inside_block:
                raise ValueError("hosts 中出现孤立的 github-fix-kit 结束标记")
            inside_block = False
            continue
        if inside_block:
            continue

        code, separator, comment = raw_line.partition("#")
        tokens = code.split()
        if len(tokens) >= 2:
            try:
                ipaddress.ip_address(tokens[0])
            except ValueError:
                out.append(raw_line.rstrip())
                continue
            hosts = tokens[1:]
            kept = [token for token in hosts if normalize_hostname(token) not in managed]
            if len(kept) != len(hosts):
                if not kept:
                    continue
                rebuilt = tokens[0] + " " + " ".join(kept)
                if separator:
                    rebuilt += " #" + comment.rstrip()
                out.append(rebuilt)
                continue
        out.append(raw_line.rstrip())

    if inside_block:
        raise ValueError("hosts 中 github-fix-kit 开始标记缺少结束标记，已中止修改")

    while out and not out[-1].strip():
        out.pop()

    if mappings:
        if out:
            out.append("")
        out.append(BEGIN_MARKER)
        out.append("# Managed by github-fix-kit. Re-run refresh_hosts.ps1 to update.")
        out.append("# Lines outside this block are preserved. Backups are stored beside this file.")
        for domain, ip in mappings:
            out.append("%s %s" % (ip, domain))
        out.append(END_MARKER)

    content = newline.join(out)
    if out:
        content += newline
    return content


def backup_hosts_file(path: Path, keep: int = 10) -> Optional[Path]:
    """Copy path to a timestamped backup beside it; return the backup path."""
    path = Path(path)
    if not path.exists():
        return None
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup = path.with_name("%s.github-fix-kit.%s.bak" % (path.name, stamp))
    counter = 1
    while backup.exists():
        backup = path.with_name("%s.github-fix-kit.%s-%d.bak" % (path.name, stamp, counter))
        counter += 1
    shutil.copy2(str(path), str(backup))
    try:
        backups = sorted(
            path.parent.glob("%s.github-fix-kit.*.bak" % path.name),
            key=lambda item: item.stat().st_mtime,
        )
        to_remove = backups[:-keep] if keep > 0 else []
        for old in to_remove:
            try:
                old.unlink()
            except OSError:
                pass
    except OSError:
        pass
    return backup


def write_hosts_atomic(path: Path, data: bytes) -> None:
    """Write through a same-directory temp file and atomically replace."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        prefix=path.name + ".tmp.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(temp_path), str(path))
    except Exception:
        try:
            temp_path.unlink()
        except OSError:
            pass
        raise


def flush_dns_cache() -> Tuple[bool, str]:
    if os.name != "nt":
        return False, "非 Windows 系统"
    result = run_command(["ipconfig.exe", "/flushdns"], timeout=20.0)
    text = str(result.get("text") or "")
    error = result.get("error")
    if error:
        return False, str(error)
    if result.get("returncode") == 0:
        return True, text
    return False, text or "ipconfig /flushdns 返回非零状态"


def paths_equal(left: Path, right: Path) -> bool:
    try:
        return os.path.normcase(os.path.abspath(str(left))) == os.path.normcase(
            os.path.abspath(str(right))
        )
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Proxy discovery
# ---------------------------------------------------------------------------


def get_environment_proxies() -> Dict[str, str]:
    wanted = {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}
    found: Dict[str, str] = {}
    for key, value in os.environ.items():
        if key.lower() in wanted and value:
            found[key] = value
    return found


def get_wininet_proxy() -> Dict[str, object]:
    info: Dict[str, object] = {}
    if os.name != "nt":
        return info
    try:
        import winreg  # type: ignore

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ) as key:
            for name in ("ProxyEnable", "ProxyServer", "AutoConfigURL", "AutoDetect"):
                try:
                    value, _kind = winreg.QueryValueEx(key, name)
                    info[name] = value
                except FileNotFoundError:
                    continue
    except Exception as exc:
        info["error"] = "%s: %s" % (type(exc).__name__, exc)
    return info


def get_winhttp_proxy() -> Dict[str, object]:
    if os.name != "nt":
        return {"configured": False, "text": ""}
    result = run_command(["netsh.exe", "winhttp", "show", "proxy"], timeout=15.0)
    text = str(result.get("text") or "")
    lower = text.lower()
    direct = (
        "direct access" in lower
        or "直接访问" in text
        or "no proxy server" in lower
        or "没有代理服务器" in text
    )
    return {"configured": not direct, "text": text, "error": result.get("error")}


def _probe_http_proxy(bind: str, port: int, timeout: float = 1.2) -> Tuple[bool, bool, str]:
    """Return (port_open, http_connect_ok, detail)."""
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection((bind, port), timeout=0.45)
        sock.settimeout(timeout)
        request = (
            "CONNECT github.com:443 HTTP/1.1\r\n"
            "Host: github.com:443\r\n"
            "Proxy-Connection: keep-alive\r\n\r\n"
        )
        sock.sendall(request.encode("ascii"))
        data = sock.recv(512)
        first = data.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        ok = bool(re.match(r"HTTP/\S+\s+200\b", first))
        return True, ok, first or "已连接，但未返回 HTTP 响应"
    except Exception as exc:
        return False, False, describe_exception(exc)
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def scan_local_proxies() -> List[Dict[str, object]]:
    """Check common localhost proxy ports, in parallel, without external tools."""
    from concurrent.futures import ThreadPoolExecutor

    targets = [("127.0.0.1", port) for port in PROXY_PORTS]
    results: List[Dict[str, object]] = []
    with ThreadPoolExecutor(max_workers=min(12, len(targets))) as executor:
        future_map = {
            executor.submit(_probe_http_proxy, bind, port): (bind, port)
            for bind, port in targets
        }
        for future in future_map:
            bind, port = future_map[future]
            try:
                port_open, http_ok, detail = future.result()
            except Exception as exc:
                port_open, http_ok, detail = False, False, describe_exception(exc)
            if port_open:
                results.append(
                    {
                        "bind": bind,
                        "port": port,
                        "http_connect": http_ok,
                        "detail": detail,
                    }
                )
    results.sort(key=lambda item: int(item["port"]))
    return results


def collect_proxy_info() -> Dict[str, object]:
    return {
        "env": get_environment_proxies(),
        "wininet": get_wininet_proxy(),
        "winhttp": get_winhttp_proxy(),
        "local": scan_local_proxies(),
    }


def proxy_setup_commands(port: int = 7890) -> List[str]:
    url = "http://127.0.0.1:%d" % port
    return [
        "# 当前 PowerShell 窗口立即生效",
        "$env:HTTP_PROXY = '%s'" % url,
        "$env:HTTPS_PROXY = '%s'" % url,
        "# 永久生效（只影响之后新开的终端）",
        'setx HTTP_PROXY "%s"' % url,
        'setx HTTPS_PROXY "%s"' % url,
    ]


# ---------------------------------------------------------------------------
# Candidate helpers
# ---------------------------------------------------------------------------


def order_candidates(
    existing: Sequence[str],
    ipv4: Sequence[str],
    ipv6: Sequence[str],
) -> List[str]:
    """Existing mappings first, then IPv4 (capped), then IPv6 (capped)."""
    result: List[str] = []
    seen = set()

    def add_list(values: Iterable[str], limit: Optional[int] = None) -> None:
        count = 0
        for value in values:
            if value in seen:
                continue
            if not is_public_ip(value):
                continue
            seen.add(value)
            result.append(value)
            count += 1
            if limit is not None and count >= limit:
                break

    add_list(existing)
    add_list(ipv4, MAX_A_CANDIDATES)
    add_list(ipv6, MAX_AAAA_CANDIDATES)
    return result


def banner(title: str) -> None:
    line = "=" * 72
    print(line)
    print("  %s" % title)
    print(
        "  Python %s | 用户 %s | 管理员: %s"
        % (sys.version.split()[0], current_user(), "是" if is_admin() else "否")
    )
    print(line)
