import argparse
import asyncio
import ipaddress
import json
import re
import socket
import sys
import time
import hashlib
from dataclasses import dataclass, asdict, field
from typing import Any, Dict, List, Optional

import paramiko
from colorama import Fore, Style, init as colorama_init
from paramiko.ssh_exception import AuthenticationException, BadAuthenticationType, SSHException


@dataclass
class HostReport:
    target: str
    port: int
    reachable: bool = False
    tcp_banner: Optional[str] = None
    ssh_banner: Optional[str] = None
    hostkey_type: Optional[str] = None
    hostkey_bits: Optional[int] = None
    hostkey_sha256: Optional[str] = None
    auth_methods: List[str] = field(default_factory=list)
    algorithms: Dict[str, List[str]] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    elapsed_ms: Optional[int] = None


def _safe_close(sock: Optional[socket.socket]) -> None:
    if sock is None:
        return
    try:
        sock.close()
    except Exception:
        pass


def _tcp_grab_banner(host: str, port: int, timeout: float) -> Optional[str]:
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        data = sock.recv(512)
        if not data:
            return None
        return data.decode("utf-8", errors="replace").strip()
    except Exception:
        return None
    finally:
        _safe_close(sock)


def _sha256_fingerprint_raw(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _parse_openssh_version(banner: str) -> Optional[float]:
    m = re.search(r"OpenSSH_(\d+)(?:\.(\d+))?", banner)
    if not m:
        return None
    major = int(m.group(1))
    minor = int(m.group(2) or 0)
    return float(f"{major}.{minor}")


def _assess_report(report: HostReport, min_openssh: Optional[float]) -> None:
    if report.ssh_banner:
        v = _parse_openssh_version(report.ssh_banner)
        if v is not None and min_openssh is not None and v < min_openssh:
            report.warnings.append(
                f"OpenSSH version appears old (detected {v}, policy minimum {min_openssh})."
            )

    auth = set(a.lower() for a in report.auth_methods)
    if "none" in auth:
        report.warnings.append("CRITICAL: Server appears to allow 'none' authentication.")
    if "password" in auth:
        report.warnings.append("Password authentication appears enabled.")
    if "keyboard-interactive" in auth:
        report.warnings.append("Keyboard-interactive authentication appears enabled.")

    algos = {k: set(v) for k, v in report.algorithms.items()}

    weak_kex = {
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1",
    }
    weak_ciphers = {
        "3des-cbc",
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
        "blowfish-cbc",
        "arcfour",
        "arcfour128",
        "arcfour256",
    }
    weak_macs = {
        "hmac-md5",
        "hmac-md5-96",
        "hmac-sha1",
        "hmac-sha1-96",
        "umac-64@openssh.com",
    }
    weak_hostkeys = {"ssh-dss"}

    kex = algos.get("kex", set())
    ciphers = algos.get("ciphers", set())
    macs = algos.get("macs", set())
    hostkeys = algos.get("hostkeys", set())

    if kex.intersection(weak_kex):
        report.warnings.append(
            "Weak KEX present: " + ", ".join(sorted(kex.intersection(weak_kex)))
        )
    if ciphers.intersection(weak_ciphers):
        report.warnings.append(
            "Weak ciphers present: "
            + ", ".join(sorted(ciphers.intersection(weak_ciphers)))
        )
    if macs.intersection(weak_macs):
        report.warnings.append(
            "Weak MACs present: " + ", ".join(sorted(macs.intersection(weak_macs)))
        )
    if hostkeys.intersection(weak_hostkeys) or (report.hostkey_type in weak_hostkeys):
        report.warnings.append("Weak hostkey algorithm present (ssh-dss).")


def probe_ssh(host: str, port: int, timeout: float, min_openssh: Optional[float]) -> HostReport:
    start = time.perf_counter()
    report = HostReport(target=host, port=port)

    report.tcp_banner = _tcp_grab_banner(host, port, timeout)

    sock: Optional[socket.socket] = None
    transport: Optional[paramiko.Transport] = None

    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)

        transport = paramiko.Transport(sock)
        transport.start_client(timeout=timeout)

        report.reachable = True
        report.ssh_banner = getattr(transport, "remote_version", None)

        try:
            key = transport.get_remote_server_key()
            if key is not None:
                report.hostkey_type = key.get_name()
                try:
                    report.hostkey_bits = key.get_bits()
                except Exception:
                    report.hostkey_bits = None
                try:
                    report.hostkey_sha256 = _sha256_fingerprint_raw(key.asbytes())
                except Exception:
                    report.hostkey_sha256 = None
        except Exception as e:
            report.errors.append(f"Hostkey read failed: {e}")

        try:
            opts = transport.get_security_options()
            report.algorithms = {
                "kex": list(getattr(opts, "kex", []) or []),
                "ciphers": list(getattr(opts, "ciphers", []) or []),
                "macs": list(getattr(opts, "macs", []) or []),
                "compression": list(getattr(opts, "compression", []) or []),
                "hostkeys": list(getattr(opts, "key_types", []) or []),
            }
        except Exception as e:
            report.errors.append(f"Algorithm enumeration failed: {e}")

        try:
            transport.auth_none("spraykit")
            report.auth_methods = ["none"]
        except BadAuthenticationType as e:
            report.auth_methods = list(getattr(e, "allowed_types", []) or [])
        except AuthenticationException:
            report.auth_methods = []
        except Exception as e:
            report.errors.append(f"Auth method discovery failed: {e}")

    except (socket.timeout, TimeoutError):
        report.errors.append("Connection timed out")
    except ConnectionResetError:
        report.errors.append("Connection reset by peer")
    except ConnectionRefusedError:
        report.errors.append("Connection refused")
    except OSError as e:
        report.errors.append(f"Socket error: {e}")
    except SSHException as e:
        report.errors.append(f"SSH protocol error: {e}")
    except Exception as e:
        report.errors.append(f"Unexpected error: {e}")
    finally:
        try:
            if transport is not None:
                transport.close()
        except Exception:
            pass
        _safe_close(sock)

    _assess_report(report, min_openssh=min_openssh)
    report.elapsed_ms = int((time.perf_counter() - start) * 1000)
    return report


def _expand_targets(raw_targets: List[str], max_hosts: int) -> List[str]:
    targets: List[str] = []

    for item in raw_targets:
        item = item.strip()
        if not item:
            continue

        if "," in item:
            for part in item.split(","):
                targets.extend(_expand_targets([part], max_hosts=max_hosts))
            continue

        if "/" in item:
            net = ipaddress.ip_network(item, strict=False)
            for idx, ip in enumerate(net.hosts()):
                if len(targets) >= max_hosts:
                    break
                targets.append(str(ip))
            continue

        targets.append(item)

    deduped: List[str] = []
    seen = set()
    for t in targets:
        if t not in seen:
            deduped.append(t)
            seen.add(t)
    return deduped[:max_hosts]


def _severity(report: HostReport) -> str:
    if not report.reachable:
        return "DOWN"
    w = " ".join(report.warnings).lower()
    if "critical" in w or "none' authentication" in w:
        return "CRITICAL"
    if report.warnings:
        return "WARN"
    return "OK"


def _print_report(report: HostReport, color: bool) -> None:
    sev = _severity(report)

    def c(txt: str, fore: str) -> str:
        if not color:
            return txt
        return fore + txt + Style.RESET_ALL

    if sev == "OK":
        header = c("[OK]", Fore.GREEN)
    elif sev == "WARN":
        header = c("[WARN]", Fore.YELLOW)
    elif sev == "CRITICAL":
        header = c("[CRITICAL]", Fore.RED + Style.BRIGHT)
    else:
        header = c("[DOWN]", Fore.LIGHTBLACK_EX)

    line = f"{header} {report.target}:{report.port}"
    if report.elapsed_ms is not None:
        line += f" ({report.elapsed_ms} ms)"
    print(line)

    if report.tcp_banner:
        print(f"  tcp_banner: {report.tcp_banner}")
    if report.ssh_banner:
        print(f"  ssh_banner: {report.ssh_banner}")

    if report.hostkey_type:
        hk = f"{report.hostkey_type}"
        if report.hostkey_bits:
            hk += f"/{report.hostkey_bits}"
        print(f"  hostkey: {hk}")
    if report.hostkey_sha256:
        print(f"  hostkey_sha256: {report.hostkey_sha256}")

    if report.auth_methods:
        print("  auth_methods: " + ", ".join(report.auth_methods))

    if report.algorithms:
        for k in ("kex", "hostkeys", "ciphers", "macs", "compression"):
            v = report.algorithms.get(k)
            if v:
                print(f"  {k}: " + ", ".join(v))

    if report.warnings:
        for w in report.warnings:
            prefix = c("  ! ", Fore.YELLOW + Style.BRIGHT) if color else "  ! "
            if w.startswith("CRITICAL"):
                prefix = c("  ! ", Fore.RED + Style.BRIGHT) if color else "  ! "
            print(prefix + w)

    if report.errors:
        for e in report.errors:
            prefix = c("  x ", Fore.RED) if color else "  x "
            print(prefix + e)


async def _run(args: argparse.Namespace) -> int:
    raw_targets: List[str] = []

    if args.target:
        raw_targets.extend(args.target)

    if args.targets_file:
        with open(args.targets_file, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    raw_targets.append(line)

    targets = _expand_targets(raw_targets, max_hosts=args.max_hosts)
    if not targets:
        print("No targets specified.", file=sys.stderr)
        return 2

    sem = asyncio.Semaphore(args.concurrency)
    reports: List[HostReport] = []

    async def one(host: str) -> None:
        async with sem:
            rep = await asyncio.to_thread(
                probe_ssh, host, args.port, args.timeout, args.min_openssh
            )
            reports.append(rep)
            _print_report(rep, color=not args.no_color)

    tasks = [asyncio.create_task(one(t)) for t in targets]
    await asyncio.gather(*tasks)

    if args.json:
        payload = {
            "generated_at": int(time.time()),
            "port": args.port,
            "timeout": args.timeout,
            "targets": targets,
            "reports": [asdict(r) for r in sorted(reports, key=lambda x: x.target)],
        }
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)

    crit = sum(1 for r in reports if _severity(r) == "CRITICAL")
    warn = sum(1 for r in reports if _severity(r) == "WARN")
    ok = sum(1 for r in reports if _severity(r) == "OK")
    down = sum(1 for r in reports if _severity(r) == "DOWN")

    if not args.no_color:
        print(
            "\nSummary: "
            + Fore.GREEN
            + str(ok)
            + Style.RESET_ALL
            + " OK, "
            + Fore.YELLOW
            + str(warn)
            + Style.RESET_ALL
            + " WARN, "
            + Fore.RED
            + Style.BRIGHT
            + str(crit)
            + Style.RESET_ALL
            + " CRITICAL, "
            + Fore.LIGHTBLACK_EX
            + str(down)
            + Style.RESET_ALL
            + " DOWN"
        )
    else:
        print(f"\nSummary: {ok} OK, {warn} WARN, {crit} CRITICAL, {down} DOWN")

    return 1 if (crit > 0) else 0


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="SprayKit",
        description="SSH exposure & hardening auditor (no password attempts).",
    )
    p.add_argument(
        "-t",
        "--target",
        action="append",
        help="Target host/IP, CIDR, or comma-separated list. Repeatable.",
    )
    p.add_argument(
        "-T",
        "--targets-file",
        help="File with targets (one per line). Lines starting with # are ignored.",
    )
    p.add_argument("-p", "--port", type=int, default=22, help="SSH port (default: 22).")
    p.add_argument(
        "-c",
        "--concurrency",
        type=int,
        default=64,
        help="Concurrent probes (default: 64).",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Socket/handshake timeout seconds (default: 5).",
    )
    p.add_argument(
        "--min-openssh",
        type=float,
        default=None,
        help="If banner indicates OpenSSH older than this, warn (example: 8.0).",
    )
    p.add_argument(
        "--max-hosts",
        type=int,
        default=4096,
        help="Cap expanded hosts (default: 4096).",
    )
    p.add_argument("--json", help="Write JSON report to this path.")
    p.add_argument("--no-color", action="store_true", help="Disable colored output.")
    return p


def main() -> int:
    args = build_arg_parser().parse_args()

    colorama_init(strip=args.no_color)

    try:
        return asyncio.run(_run(args))
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
