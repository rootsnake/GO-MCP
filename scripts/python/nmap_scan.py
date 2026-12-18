#!/usr/bin/env python3
"""
nmap_scan.py - Wrapper seguro e estruturado para Nmap no AGENT-GO.
"""

import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple


SCRIPT_VERSION = 2
DEFAULT_TIMEOUT = 180
DEFAULT_MAX_HOSTS = 1024
DEFAULT_AUTOM_BIN = Path(r"C:\AUTOM\bin\nmap.exe")
DEFAULT_OUTPUT_ROOT = Path(r"C:\AUTOM\AGENT-GO\output")

PROFILES: Dict[str, Dict[str, Any]] = {
    "discover": {
        "order": 1,
        "depth": "passive",
        "pentest_phase": "Reconhecimento passivo / Pré-engajamento",
        "iso_27001": ["5.7", "8.9"],
        "requires_nmap": False,
        "allow_wide_16": True,
        "max_recommended_hosts": 65536,
        "default_timeout": 15,
        "nmap_args": [],
        "description": "Lista interfaces, rotas IPv4 privadas e disponibilidade do nmap.exe sem emitir pacotes.",
    },
    "ping-sweep": {
        "order": 2,
        "depth": "discrete-discovery",
        "pentest_phase": "Host Discovery (Reconhecimento de rede)",
        "iso_27001": ["8.9", "8.20"],
        "requires_nmap": True,
        "allow_wide_16": True,
        "max_recommended_hosts": 65536,
        "default_timeout": 180,
        "nmap_args": ["-sn", "-n", "-PE", "-T2"],
        "description": "Descoberta discreta de hosts ativos em IP/32, range, /24 ou /16 sem DNS reverso.",
    },
    "arp-lan": {
        "order": 3,
        "depth": "discrete-l2",
        "pentest_phase": "Host Discovery local (Camada 2)",
        "iso_27001": ["8.9", "8.20"],
        "requires_nmap": True,
        "allow_wide_16": False,
        "max_recommended_hosts": 4096,
        "default_timeout": 120,
        "nmap_args": ["-sn", "-PR", "-n"],
        "description": "Descoberta ARP em rede local direta para identificar IPs ativos, MAC e fabricante (NIC).",
    },
    "quick-ports": {
        "order": 4,
        "depth": "discrete-ports",
        "pentest_phase": "Enumeração de portas (Top 100)",
        "iso_27001": ["8.9", "8.16"],
        "requires_nmap": True,
        "allow_wide_16": False,
        "max_recommended_hosts": 1024,
        "default_timeout": 180,
        "nmap_args": ["-sT", "-F", "-n", "-T2", "--open"],
        "description": "Varredura TCP discreta das top 100 portas em hosts únicos (/32 / IP), ranges ou /24.",
    },
    "web-ports": {
        "order": 5,
        "depth": "targeted-web",
        "pentest_phase": "Enumeração de superfície HTTP/API",
        "iso_27001": ["8.9", "8.20", "8.23"],
        "requires_nmap": True,
        "allow_wide_16": False,
        "max_recommended_hosts": 1024,
        "default_timeout": 180,
        "nmap_args": ["-sT", "-p", "80,443,5050,8080,8443,8787,18872", "-n", "-T2", "--open"],
        "description": "Verifica portas HTTP/HTTPS, proxies, painéis e APIs internas nos alvos.",
    },
    "db-infra-ports": {
        "order": 6,
        "depth": "targeted-infra-db",
        "pentest_phase": "Enumeração de infraestrutura e bancos",
        "iso_27001": ["8.9", "8.20"],
        "requires_nmap": True,
        "allow_wide_16": False,
        "max_recommended_hosts": 1024,
        "default_timeout": 180,
        "nmap_args": ["-sT", "-p", "22,80,443,3306,5432,6379,27017,1433", "-n", "-T2", "--open"],
        "description": "Localiza SSH, bancos de dados (MariaDB, PostgreSQL, MSSQL) e caches em alvos autorizados.",
    },
    "win-mgmt-ports": {
        "order": 7,
        "depth": "targeted-windows",
        "pentest_phase": "Enumeração de hosts Windows / WinRM / RDP",
        "iso_27001": ["8.9", "8.20"],
        "requires_nmap": True,
        "allow_wide_16": False,
        "max_recommended_hosts": 1024,
        "default_timeout": 180,
        "nmap_args": ["-sT", "-p", "135,139,445,3389,5985,5986", "-n", "-T2", "--open"],
        "description": "Identifica hosts Windows (ex.: LAN02, estações e servidores) com RPC, SMB, RDP ou WinRM.",
    },
    "service-version": {
        "order": 8,
        "depth": "deep-version",
        "pentest_phase": "Service & Version Enumeration",
        "iso_27001": ["5.7", "8.9"],
        "requires_nmap": True,
        "allow_wide_16": False,
        "max_recommended_hosts": 64,
        "default_timeout": 240,
        "nmap_args": ["-sT", "-sV", "--version-light", "-n", "-T2", "--open"],
        "description": "Detecta serviço, produto e versão leve em portas abertas (recomendado para IP/32 ou poucos hosts).",
    },
    "http-probe-deep": {
        "order": 9,
        "depth": "deep-http",
        "pentest_phase": "Enumeração profunda de serviços HTTP/HTTPS",
        "iso_27001": ["8.9", "8.23", "8.24"],
        "requires_nmap": True,
        "allow_wide_16": False,
        "max_recommended_hosts": 64,
        "default_timeout": 240,
        "nmap_args": ["-sT", "-p", "80,443,8080,8443", "-n", "-T2", "--script", "http-title,http-headers", "--open"],
        "description": "Coleta título de página e cabeçalhos HTTP em serviços web de escopo reduzido.",
    },
    "deep-safe-audit": {
        "order": 10,
        "depth": "deep-nse-safe",
        "pentest_phase": "Enumeração profunda não-intrusiva (NSE safe)",
        "iso_27001": ["8.9", "8.16", "5.28"],
        "requires_nmap": True,
        "allow_wide_16": False,
        "max_recommended_hosts": 32,
        "default_timeout": 300,
        "nmap_args": ["-sT", "--top-ports", "50", "-n", "-T2", "--script", "safe", "--open"],
        "description": "Varredura mais profunda com scripts NSE seguros em host único (IP ou /32) ou faixa pequena.",
    },
}

IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def run_stamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def emit_json(payload: Dict[str, Any], exit_code: int = 0) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    sys.exit(exit_code)


def error_payload(
    code: str,
    message: str,
    profile: Optional[str] = None,
    target: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "schema_version": SCRIPT_VERSION,
        "ok": False,
        "status": "error",
        "timestamp": utc_now_iso(),
        "error": {"code": code, "message": message},
    }
    if profile:
        data["profile"] = profile
    if target:
        data["target"] = target
    if extra:
        data.update(extra)
    return data


def is_valid_ipv4(value: str) -> bool:
    if not IPV4_RE.match(value.strip()):
        return False
    try:
        ipaddress.IPv4Address(value.strip())
        return True
    except ValueError:
        return False


def is_private_ipv4(addr: ipaddress.IPv4Address) -> bool:
    return bool(addr.is_private and not addr.is_loopback and not addr.is_link_local and not addr.is_multicast)


def find_nmap_executable() -> Optional[str]:
    script_dir = Path(__file__).resolve().parent
    candidate_paths = [
        DEFAULT_AUTOM_BIN,
        script_dir.parents[2] / "bin" / "nmap.exe" if len(script_dir.parents) >= 3 else Path(),
        Path(r"C:\Program Files (x86)\Nmap\nmap.exe"),
        Path(r"C:\Program Files\Nmap\nmap.exe"),
    ]
    for candidate in candidate_paths:
        if candidate and str(candidate) != "." and candidate.is_file():
            return str(candidate)
    which_nmap = shutil.which("nmap") or shutil.which("nmap.exe")
    return which_nmap or None


def find_nmap_datadir(nmap_exe: str) -> Optional[str]:
    exe_path = Path(nmap_exe)
    for folder in [exe_path.parent, Path(r"C:\Program Files (x86)\Nmap"), Path(r"C:\Program Files\Nmap")]:
        if (folder / "nmap-services").is_file() and (folder / "nmap-protocols").is_file():
            return str(folder)
    return None


def _decode_system_output(raw: bytes) -> str:
    for enc in ("utf-8", "cp1252", "cp850", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def parse_windows_routes() -> Tuple[List[Dict[str, str]], List[str]]:
    routes: List[Dict[str, str]] = []
    gateways: List[str] = []
    try:
        proc = subprocess.run(["route", "print", "-4"], capture_output=True, timeout=10)
    except Exception:
        return routes, gateways

    text = _decode_system_output(proc.stdout or b"")
    seen_routes = set()
    seen_gw = set()

    for line in text.splitlines():
        clean_line = re.sub(r"\bNo\s+v[íi]nculo\b", "On-link", line, flags=re.IGNORECASE)
        clean_line = re.sub(r"\bOn-link\b", "On-link", clean_line, flags=re.IGNORECASE)
        parts = clean_line.split()
        if len(parts) < 4:
            continue

        dest, mask, gw = parts[0], parts[1], parts[2]
        metric = parts[4] if (gw == "On-link" and len(parts) >= 5) else parts[3]

        if not (is_valid_ipv4(dest) and is_valid_ipv4(mask)):
            continue
        if gw != "On-link" and not is_valid_ipv4(gw):
            continue
        if not re.match(r"^\d+$", metric):
            continue

        try:
            dest_ip = ipaddress.IPv4Address(dest)
            mask_ip = ipaddress.IPv4Address(mask)
        except ValueError:
            continue

        if gw != "On-link":
            gw_ip = ipaddress.IPv4Address(gw)
            if is_private_ipv4(gw_ip) and str(gw_ip) not in seen_gw:
                seen_gw.add(str(gw_ip))
                gateways.append(str(gw_ip))

        if dest_ip == ipaddress.IPv4Address("0.0.0.0") or dest_ip.is_multicast:
            continue

        if is_private_ipv4(dest_ip):
            try:
                cidr = str(ipaddress.IPv4Network(f"{dest_ip}/{mask_ip}", strict=False))
            except ValueError:
                cidr = f"{dest_ip}/{mask_ip}"
            route_key = (cidr, gw, metric)
            if route_key not in seen_routes:
                seen_routes.add(route_key)
                routes.append({"network": cidr, "gateway": gw, "metric": metric})

    return routes, gateways


def discover_local_network() -> Dict[str, Any]:
    interfaces: List[Dict[str, Any]] = []
    local_ipv4s: List[str] = []
    warnings: List[str] = []

    try:
        import socket
        hostname = socket.gethostname()
        v4_set: List[str] = []
        v6_set: List[str] = []
        for item in socket.getaddrinfo(hostname, None):
            sockaddr = item[4]
            if not sockaddr:
                continue
            ip_str = str(sockaddr[0]).split("%")[0]
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            if ip_obj.version == 4 and not ip_obj.is_loopback and ip_str not in v4_set:
                v4_set.append(ip_str)
            elif ip_obj.version == 6 and not ip_obj.is_loopback and ip_str not in v6_set:
                v6_set.append(ip_str)
        local_ipv4s = v4_set
        if v4_set or v6_set:
            interfaces.append({
                "name": "addresses-visible-to-python",
                "type": "unknown",
                "addresses": v4_set + v6_set,
                "note": "Inventário básico da biblioteca padrão; não identifica com fiabilidade o tipo físico da interface nem todas as rotas.",
            })
    except Exception as exc:
        warnings.append(f"Falha ao listar endereços locais: {exc}")

    private_routes, gateways_seen = parse_windows_routes() if os.name == "nt" else ([], [])

    suggested_targets: List[str] = []
    for ip_str in local_ipv4s:
        try:
            ip_obj = ipaddress.IPv4Address(ip_str)
            if is_private_ipv4(ip_obj):
                net24 = str(ipaddress.IPv4Network(f"{ip_str}/24", strict=False))
                if net24 not in suggested_targets:
                    suggested_targets.append(net24)
        except ValueError:
            continue

    for fallback_net in ("192.168.1.0/24", "192.168.200.0/24", "10.0.0.0/24"):
        if fallback_net not in suggested_targets:
            suggested_targets.append(fallback_net)

    return {
        "interfaces": interfaces,
        "gateways_seen": gateways_seen,
        "private_routes": private_routes,
        "suggested_targets": suggested_targets,
        "warnings": warnings,
    }


def parse_and_validate_target(
    raw_target: str,
    profile_cfg: Dict[str, Any],
    max_hosts_override: Optional[int] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    target = raw_target.strip()
    if not target:
        return None, error_payload("INVALID_TARGET", "Alvo vazio ou inválido.", target=raw_target)
    if any(ch in target for ch in (";", "&", "|", "`", "$", "(", ")", "<", ">", " ")):
        return None, error_payload("INVALID_TARGET", "Caracteres inválidos no alvo.", target=target)

    allow_wide_16 = bool(profile_cfg.get("allow_wide_16", False))
    max_hosts = max_hosts_override if max_hosts_override is not None else int(
        profile_cfg.get("max_recommended_hosts", DEFAULT_MAX_HOSTS)
    )

    if "-" in target and "/" not in target:
        parts = target.split("-")
        if len(parts) != 2 or not is_valid_ipv4(parts[0]) or not is_valid_ipv4(parts[1]):
            return None, error_payload(
                "INVALID_TARGET_RANGE",
                "Range IPv4 inválido. Use formato IP_INICIAL-IP_FINAL (ex.: 192.168.200.1-192.168.200.50).",
                target=target,
            )
        start_ip = ipaddress.IPv4Address(parts[0].strip())
        end_ip = ipaddress.IPv4Address(parts[1].strip())
        if int(end_ip) < int(start_ip):
            return None, error_payload("INVALID_TARGET_RANGE", "IP final menor que o IP inicial.", target=target)
        if not (is_private_ipv4(start_ip) and is_private_ipv4(end_ip)):
            return None, error_payload(
                "NON_PRIVATE_TARGET",
                "Apenas endereços IPv4 privados (RFC 1918 / CGNAT privado) são permitidos.",
                target=target,
            )
        host_count = int(end_ip) - int(start_ip) + 1
        if host_count > max_hosts:
            return None, error_payload(
                "TARGET_TOO_LARGE",
                f"Quantidade de hosts ({host_count}) excede o limite permitido ({max_hosts}) para o perfil.",
                target=target,
            )
        return {
            "normalized_target": f"{start_ip}-{end_ip}",
            "target_type": "range",
            "host_count": host_count,
            "nmap_target": f"{start_ip}-{end_ip}",
        }, None

    try:
        if "/" in target:
            net = ipaddress.IPv4Network(target, strict=False)
            if net.prefixlen < 16:
                return None, error_payload("CIDR_TOO_BROAD", "Prefixo CIDR menor que /16 não é permitido.", target=target)
            if net.prefixlen == 16 and not allow_wide_16:
                return None, error_payload(
                    "WIDE_16_NOT_ALLOWED_FOR_PROFILE",
                    "Este perfil não permite sub-redes /16; use /24, range ou host único.",
                    target=target,
                )
            if not is_private_ipv4(net.network_address):
                return None, error_payload("NON_PRIVATE_TARGET", "Apenas redes IPv4 privadas são permitidas.", target=target)
            host_count = net.num_addresses if net.prefixlen == 32 else max(net.num_addresses - 2, 1)
            if host_count > max_hosts:
                return None, error_payload(
                    "TARGET_TOO_LARGE",
                    f"Quantidade de hosts ({host_count}) excede o limite ({max_hosts}) para o perfil.",
                    target=target,
                )
            return {
                "normalized_target": str(net),
                "target_type": "host_32" if net.prefixlen == 32 else f"cidr_{net.prefixlen}",
                "host_count": host_count,
                "nmap_target": str(net),
            }, None

        ip_obj = ipaddress.IPv4Address(target)
        if not is_private_ipv4(ip_obj):
            return None, error_payload("NON_PRIVATE_TARGET", "Apenas endereços IPv4 privados são permitidos.", target=target)
        return {
            "normalized_target": str(ip_obj),
            "target_type": "single_ip",
            "host_count": 1,
            "nmap_target": str(ip_obj),
        }, None
    except ValueError as exc:
        return None, error_payload("INVALID_TARGET", f"Alvo IPv4 inválido: {exc}", target=target)


def parse_xml_hosts(xml_text: str) -> List[Dict[str, Any]]:
    hosts: List[Dict[str, Any]] = []
    if not xml_text.strip():
        return hosts
    root = ET.fromstring(xml_text)
    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        state = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"
        ipv4_addr = None
        mac_addr = None
        vendor = None
        for addr_el in host_el.findall("address"):
            addr_type = addr_el.attrib.get("addrtype", "")
            addr_val = addr_el.attrib.get("addr", "")
            if addr_type == "ipv4" and addr_val:
                ipv4_addr = addr_val
            elif addr_type == "mac" and addr_val:
                mac_addr = addr_val
                vendor = addr_el.attrib.get("vendor") or None

        hostnames: List[str] = []
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            for hn_el in hostnames_el.findall("hostname"):
                name = hn_el.attrib.get("name", "").strip()
                if name and name not in hostnames:
                    hostnames.append(name)

        ports_list: List[Dict[str, Any]] = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                protocol = port_el.attrib.get("protocol", "tcp")
                try:
                    port_num = int(port_el.attrib.get("portid", "0"))
                except ValueError:
                    port_num = 0
                p_state_el = port_el.find("state")
                p_state = p_state_el.attrib.get("state", "unknown") if p_state_el is not None else "unknown"
                svc_el = port_el.find("service")
                service_info: Optional[Dict[str, Any]] = None
                if svc_el is not None:
                    svc_name = svc_el.attrib.get("name")
                    svc_product = svc_el.attrib.get("product")
                    svc_version = svc_el.attrib.get("version")
                    svc_extrainfo = svc_el.attrib.get("extrainfo")
                    if any([svc_name, svc_product, svc_version, svc_extrainfo]):
                        service_info = {
                            "name": svc_name or None,
                            "product": svc_product or None,
                            "version": svc_version or None,
                            "extrainfo": svc_extrainfo or None,
                        }
                scripts_out: List[Dict[str, str]] = []
                for scr_el in port_el.findall("script"):
                    scr_id = scr_el.attrib.get("id", "")
                    scr_output = scr_el.attrib.get("output", "")
                    if scr_id:
                        scripts_out.append({"id": scr_id, "output": scr_output})
                port_entry: Dict[str, Any] = {"port": port_num, "protocol": protocol, "state": p_state}
                if service_info:
                    port_entry["service"] = service_info
                if scripts_out:
                    port_entry["scripts"] = scripts_out
                ports_list.append(port_entry)

        hosts.append({
            "ip": ipv4_addr,
            "state": state,
            "mac": mac_addr,
            "vendor": vendor,
            "hostnames": hostnames,
            "ports": ports_list,
        })
    return hosts


def _atomic_write_json(target_file: Path, payload: Dict[str, Any]) -> None:
    target_file.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".json", dir=str(target_file.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, str(target_file))
    except Exception:
        try:
            if os.path.exists(tmp_name):
                os.remove(tmp_name)
        except OSError:
            pass
        raise


def persist_output_artifacts(
    output_root: Optional[Path],
    kind: str,
    profile_name: Optional[str],
    iso_controls: List[str],
    payload: Dict[str, Any],
    stamp: str,
) -> Dict[str, Any]:
    if not output_root:
        return {"enabled": False, "written": []}
    security_latest = output_root / "latest" / "security"
    runs_dir = output_root / "runs"
    written: List[str] = []

    if kind == "discover":
        latest_file = security_latest / "nmap_discover.json"
        run_file = runs_dir / f"nmap-discover-{stamp}.json"
    else:
        latest_file = security_latest / "nmap_scan.json"
        slug = (profile_name or "scan").replace("_", "-")
        run_file = runs_dir / f"nmap-{slug}-{stamp}.json"

    _atomic_write_json(latest_file, payload)
    written.append(str(latest_file))
    _atomic_write_json(run_file, payload)
    written.append(str(run_file))

    if kind == "scan" and iso_controls:
        for ctrl in iso_controls:
            clean_ctrl = ctrl.strip()
            if not clean_ctrl:
                continue
            iso_latest = security_latest / f"iso-{clean_ctrl}.json"
            iso_run = runs_dir / f"iso-{clean_ctrl}-{stamp}.json"
            _atomic_write_json(iso_latest, payload)
            written.append(str(iso_latest))
            _atomic_write_json(iso_run, payload)
            written.append(str(iso_run))

    return {
        "enabled": True,
        "output_root": str(output_root),
        "latest_file": str(latest_file),
        "run_file": str(run_file),
        "written": written,
    }


def profiles_summary_list() -> List[Dict[str, Any]]:
    ordered = sorted(PROFILES.items(), key=lambda item: item[1]["order"])
    return [
        {
            "profile": name,
            "order": cfg["order"],
            "depth": cfg["depth"],
            "pentest_phase": cfg["pentest_phase"],
            "iso_27001": cfg["iso_27001"],
            "allow_wide_16": cfg["allow_wide_16"],
            "max_recommended_hosts": cfg["max_recommended_hosts"],
            "default_timeout": cfg["default_timeout"],
            "description": cfg["description"],
        }
        for name, cfg in ordered
    ]


def resolve_output_root(raw_arg: Optional[str]) -> Optional[Path]:
    if raw_arg:
        cleaned = raw_arg.strip()
        if cleaned.lower() in ("none", "off", "false", "disable", "disabled"):
            return None
        return Path(cleaned)
    env_val = os.environ.get("AGENT_GO_OUTPUT_DIR", "").strip()
    if env_val:
        if env_val.lower() in ("none", "off", "false", "disable", "disabled"):
            return None
        return Path(env_val)
    return DEFAULT_OUTPUT_ROOT


def cmd_profiles(_: argparse.Namespace) -> None:
    emit_json({
        "schema_version": SCRIPT_VERSION,
        "ok": True,
        "status": "profiles",
        "timestamp": utc_now_iso(),
        "framework": "ISO/IEC 27001:2022",
        "profiles": profiles_summary_list(),
    })


def cmd_discover(args: argparse.Namespace) -> None:
    nmap_path = find_nmap_executable()
    net_info = discover_local_network()
    stamp = run_stamp()
    output_root = resolve_output_root(getattr(args, "output_dir", None))

    payload: Dict[str, Any] = {
        "schema_version": SCRIPT_VERSION,
        "ok": True,
        "status": "discovered",
        "timestamp": utc_now_iso(),
        "nmap_available": bool(nmap_path),
        "nmap_path": nmap_path,
        "interfaces": net_info["interfaces"],
        "gateways_seen": net_info["gateways_seen"],
        "private_routes": net_info["private_routes"],
        "suggested_targets": net_info["suggested_targets"],
        "profiles_available": profiles_summary_list(),
        "warnings": net_info["warnings"],
        "note": "Redes descobertas ou sugeridas não são autorização para as analisar. Confirme o escopo com o responsável pela rede.",
    }

    if output_root:
        try:
            payload["artifacts"] = persist_output_artifacts(
                output_root=output_root,
                kind="discover",
                profile_name="discover",
                iso_controls=PROFILES["discover"]["iso_27001"],
                payload=payload,
                stamp=stamp,
            )
        except Exception as exc:
            payload["warnings"].append(f"Falha ao persistir em {output_root}: {exc}")

    emit_json(payload)


def cmd_scan(args: argparse.Namespace) -> None:
    profile_name = args.profile
    if profile_name not in PROFILES:
        emit_json(error_payload("UNKNOWN_PROFILE", f"Perfil desconhecido: {profile_name}", profile=profile_name), exit_code=1)

    profile_cfg = PROFILES[profile_name]

    if not args.confirm_authorized:
        emit_json(
            error_payload(
                "AUTHORIZATION_REQUIRED",
                "Execução bloqueada: informe --confirm-authorized após confirmar autorização explícita para o alvo privado.",
                profile=profile_name,
                target=args.target,
            ),
            exit_code=1,
        )

    target_info, target_err = parse_and_validate_target(args.target, profile_cfg, args.max_hosts)
    if target_err:
        emit_json(target_err, exit_code=1)
    assert target_info is not None

    nmap_path = find_nmap_executable()
    if not nmap_path:
        emit_json(
            error_payload(
                "NMAP_NOT_FOUND",
                "Binário nmap.exe não encontrado em C:\\AUTOM\\bin, PATH ou diretórios padrão do Nmap.",
                profile=profile_name,
                target=target_info["normalized_target"],
            ),
            exit_code=1,
        )
    assert nmap_path is not None

    timeout_sec = args.timeout if args.timeout is not None else int(profile_cfg.get("default_timeout", DEFAULT_TIMEOUT))
    base_args = list(profile_cfg["nmap_args"])
    if profile_name == "ping-sweep" and target_info["target_type"] == "cidr_16":
        base_args = ["-sn", "-n", "-PE", "-T3"]

    datadir = find_nmap_datadir(nmap_path)
    datadir_args = ["--datadir", datadir] if datadir else []
    cmd = [nmap_path, *datadir_args, *base_args, "-oX", "-", target_info["nmap_target"]]

    started_at = utc_now_iso()
    t0 = time.monotonic()

    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        duration_ms = int((time.monotonic() - t0) * 1000)
        emit_json(
            error_payload(
                "NMAP_TIMEOUT",
                f"Tempo limite de {timeout_sec}s excedido durante a execução do Nmap.",
                profile=profile_name,
                target=target_info["normalized_target"],
                extra={"started_at": started_at, "duration_ms": duration_ms, "command": cmd},
            ),
            exit_code=1,
        )
    except Exception as exc:
        duration_ms = int((time.monotonic() - t0) * 1000)
        emit_json(
            error_payload(
                "NMAP_EXECUTION_ERROR",
                f"Falha ao executar nmap: {exc}",
                profile=profile_name,
                target=target_info["normalized_target"],
                extra={"started_at": started_at, "duration_ms": duration_ms, "command": cmd},
            ),
            exit_code=1,
        )

    duration_ms = int((time.monotonic() - t0) * 1000)
    stdout_text = _decode_system_output(proc.stdout or b"")
    stderr_text = _decode_system_output(proc.stderr or b"").strip()

    if proc.returncode != 0 and "<nmaprun" not in stdout_text:
        emit_json(
            error_payload(
                "NMAP_NONZERO_EXIT",
                f"Nmap retornou código {proc.returncode}.",
                profile=profile_name,
                target=target_info["normalized_target"],
                extra={"started_at": started_at, "duration_ms": duration_ms, "command": cmd, "stderr": stderr_text[:2000]},
            ),
            exit_code=1,
        )

    try:
        hosts = parse_xml_hosts(stdout_text)
    except ET.ParseError as exc:
        emit_json(
            error_payload(
                "XML_PARSE_ERROR",
                f"Falha ao interpretar saída XML do Nmap: {exc}",
                profile=profile_name,
                target=target_info["normalized_target"],
                extra={"started_at": started_at, "duration_ms": duration_ms, "command": cmd, "stderr": stderr_text[:2000]},
            ),
            exit_code=1,
        )

    hosts_up = sum(1 for h in hosts if h.get("state") == "up")
    open_ports_total = sum(1 for h in hosts for p in h.get("ports", []) if p.get("state") == "open")

    warnings: List[str] = []
    if proc.returncode != 0:
        warnings.append(f"Nmap encerrou com código {proc.returncode}; resultados parciais podem ter sido coletados.")
    if stderr_text:
        warnings.append(stderr_text[:1000])

    stamp = run_stamp()
    output_root = resolve_output_root(getattr(args, "output_dir", None))
    iso_controls = list(profile_cfg.get("iso_27001", []))

    payload: Dict[str, Any] = {
        "schema_version": SCRIPT_VERSION,
        "ok": True,
        "status": "completed",
        "timestamp": utc_now_iso(),
        "started_at": started_at,
        "duration_ms": duration_ms,
        "profile": profile_name,
        "depth": profile_cfg["depth"],
        "pentest_phase": profile_cfg["pentest_phase"],
        "iso_27001": iso_controls,
        "target": target_info["normalized_target"],
        "target_type": target_info["target_type"],
        "host_count_estimate": target_info["host_count"],
        "command": cmd,
        "summary": {
            "hosts_total_parsed": len(hosts),
            "hosts_up": hosts_up,
            "open_ports_total": open_ports_total,
        },
        "hosts": hosts,
        "warnings": warnings,
    }

    if output_root:
        try:
            payload["artifacts"] = persist_output_artifacts(
                output_root=output_root,
                kind="scan",
                profile_name=profile_name,
                iso_controls=iso_controls,
                payload=payload,
                stamp=stamp,
            )
        except Exception as exc:
            payload["warnings"].append(f"Falha ao persistir em {output_root}: {exc}")

    emit_json(payload, exit_code=0)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Wrapper seguro e estruturado para Nmap (AGENT-GO).")
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    p_profiles = subparsers.add_parser("profiles", help="Lista os perfis disponíveis e metadados.")
    p_profiles.set_defaults(func=cmd_profiles)

    p_discover = subparsers.add_parser("discover", help="Descobre ambiente local e disponibilidade do Nmap.")
    p_discover.add_argument("--output-dir", default=None, help="Diretório raiz de saída.")
    p_discover.set_defaults(func=cmd_discover)

    p_scan = subparsers.add_parser("scan", help="Executa varredura controlada em alvo IPv4 privado autorizado.")
    p_scan.add_argument("--profile", required=True, choices=sorted(PROFILES.keys()), help="Perfil de varredura.")
    p_scan.add_argument("--target", required=True, help="Alvo IPv4 privado.")
    p_scan.add_argument("--confirm-authorized", action="store_true", help="Confirma autorização explícita.")
    p_scan.add_argument("--timeout", type=int, default=None, help="Timeout em segundos.")
    p_scan.add_argument("--max-hosts", type=int, default=None, help="Limite máximo de hosts.")
    p_scan.add_argument("--output-dir", default=None, help="Diretório raiz de saída.")
    p_scan.set_defaults(func=cmd_scan)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()