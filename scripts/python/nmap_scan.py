#!/usr/bin/env python3
"""Inventário de redes locais e varredura controlada com Nmap (10 perfis).

Mantém exigência de --confirm-authorized para scans ativos, restringe a
endereços/redes IPv4 privados, normaliza IP direto e /32 como alvo único
(`single_host`), suporta ranges, /24 e /16, e prioriza execução discreta
(-n e timing controlado) do reconhecimento até a enumeração mais profunda.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 2
DEFAULT_SUGGESTIONS = ["192.168.1.0/24", "192.168.200.0/24", "10.0.0.0/24"]
MAX_HOSTS_DEFAULT = 256
MAX_HOSTS_WIDE_DISCOVERY = 65536

PROFILES: dict[str, dict[str, Any]] = {
    "discover": {
        "order": 1,
        "depth": "passive",
        "pentest_phase": "Reconhecimento passivo / Pré-engajamento",
        "iso_27001": ["5.7", "8.9"],
        "nmap_args": [],
        "requires_nmap": False,
        "allow_wide_16": True,
        "max_recommended_hosts": 65536,
        "default_timeout": 15,
        "description": "Lista interfaces, rotas IPv4 privadas e disponibilidade do nmap.exe sem emitir pacotes.",
    },
    "ping-sweep": {
        "order": 2,
        "depth": "discrete-discovery",
        "pentest_phase": "Host Discovery (Reconhecimento de rede)",
        "iso_27001": ["8.9", "8.20"],
        "nmap_args": ["-sn", "-n", "-PE", "-T2"],
        "wide_16_args": ["-sn", "-n", "-PE", "-T3"],
        "requires_nmap": True,
        "allow_wide_16": True,
        "max_recommended_hosts": 65536,
        "default_timeout": 180,
        "description": "Descoberta discreta de hosts ativos em IP/32, range, /24 ou /16 sem DNS reverso.",
    },
    "arp-lan": {
        "order": 3,
        "depth": "discrete-l2",
        "pentest_phase": "Host Discovery local (Camada 2)",
        "iso_27001": ["8.9", "8.20"],
        "nmap_args": ["-sn", "-PR", "-n"],
        "requires_nmap": True,
        "allow_wide_16": False,
        "max_recommended_hosts": 4096,
        "default_timeout": 120,
        "description": "Descoberta ARP em rede local direta para identificar IPs ativos, MAC e fabricante (NIC).",
    },
    "quick-ports": {
        "order": 4,
        "depth": "discrete-ports",
        "pentest_phase": "Enumeração de portas (Top 100)",
        "iso_27001": ["8.9", "8.16"],
        "nmap_args": ["-sT", "-F", "-n", "-T2", "--open"],
        "requires_nmap": True,
        "allow_wide_16": False,
        "max_recommended_hosts": 1024,
        "default_timeout": 180,
        "description": "Varredura TCP discreta das top 100 portas em hosts únicos (/32 / IP), ranges ou /24.",
    },
    "web-ports": {
        "order": 5,
        "depth": "targeted-web",
        "pentest_phase": "Enumeração de superfície HTTP/API",
        "iso_27001": ["8.9", "8.20", "8.23"],
        "nmap_args": ["-sT", "-p", "80,443,5050,8080,8443,8787,18872", "-n", "-T2", "--open"],
        "requires_nmap": True,
        "allow_wide_16": False,
        "max_recommended_hosts": 1024,
        "default_timeout": 180,
        "description": "Verifica portas HTTP/HTTPS, proxies, painéis e APIs internas nos alvos.",
    },
    "db-infra-ports": {
        "order": 6,
        "depth": "targeted-infra-db",
        "pentest_phase": "Enumeração de infraestrutura e bancos",
        "iso_27001": ["8.9", "8.20"],
        "nmap_args": ["-sT", "-p", "22,80,443,3306,5432,6379,27017,1433", "-n", "-T2", "--open"],
        "requires_nmap": True,
        "allow_wide_16": False,
        "max_recommended_hosts": 1024,
        "default_timeout": 180,
        "description": "Localiza SSH, bancos de dados (MariaDB, PostgreSQL, MSSQL) e caches em alvos autorizados.",
    },
    "win-mgmt-ports": {
        "order": 7,
        "depth": "targeted-windows",
        "pentest_phase": "Enumeração de hosts Windows / WinRM / RDP",
        "iso_27001": ["8.9", "8.20"],
        "nmap_args": ["-sT", "-p", "135,139,445,3389,5985,5986", "-n", "-T2", "--open"],
        "requires_nmap": True,
        "allow_wide_16": False,
        "max_recommended_hosts": 1024,
        "default_timeout": 180,
        "description": "Identifica hosts Windows (ex.: LAN02, estações e servidores) com RPC, SMB, RDP ou WinRM.",
    },
    "service-version": {
        "order": 8,
        "depth": "deep-version",
        "pentest_phase": "Service & Version Enumeration",
        "iso_27001": ["5.7", "8.9"],
        "nmap_args": ["-sT", "-sV", "--version-light", "-n", "-T2", "--open"],
        "requires_nmap": True,
        "allow_wide_16": False,
        "max_recommended_hosts": 64,
        "default_timeout": 240,
        "description": "Detecta serviço, produto e versão leve em portas abertas (recomendado para IP/32 ou poucos hosts).",
    },
    "http-probe-deep": {
        "order": 9,
        "depth": "deep-http",
        "pentest_phase": "Enumeração profunda de serviços HTTP/HTTPS",
        "iso_27001": ["8.9", "8.23", "8.24"],
        "nmap_args": [
            "-sT",
            "-p",
            "80,443,8080,8443",
            "-n",
            "-T2",
            "--script",
            "http-title,http-headers",
            "--open",
        ],
        "requires_nmap": True,
        "allow_wide_16": False,
        "max_recommended_hosts": 64,
        "default_timeout": 240,
        "description": "Coleta título de página e cabeçalhos HTTP em serviços web de escopo reduzido.",
    },
    "deep-safe-audit": {
        "order": 10,
        "depth": "deep-nse-safe",
        "pentest_phase": "Enumeração profunda não-intrusiva (NSE safe)",
        "iso_27001": ["8.9", "8.16", "5.28"],
        "nmap_args": ["-sT", "--top-ports", "50", "-n", "-T2", "--script", "safe", "--open"],
        "requires_nmap": True,
        "allow_wide_16": False,
        "max_recommended_hosts": 32,
        "default_timeout": 300,
        "description": "Varredura mais profunda com scripts NSE seguros em host único (IP ou /32) ou faixa pequena.",
    },
}


def now_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def emit(payload: dict[str, Any], exit_code: int = 0) -> int:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    return exit_code


def error_payload(message: str, code: str) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": False,
        "status": "error",
        "timestamp": now_utc(),
        "error": {"code": code, "message": message},
    }


def find_nmap_executable() -> str | None:
    found = shutil.which("nmap")
    if found:
        return found
    if os.name == "nt":
        candidates = [
            Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Nmap" / "nmap.exe",
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Nmap" / "nmap.exe",
        ]
        for path in candidates:
            if path.is_file():
                return str(path)
    return None


def discover_interfaces() -> list[dict[str, Any]]:
    """Return interface addresses visible to the OS using the standard library."""
    found: dict[str, set[str]] = {}
    try:
        hostnames = {socket.gethostname(), "localhost"}
        for hostname in hostnames:
            for item in socket.getaddrinfo(hostname, None, type=socket.SOCK_DGRAM):
                address = item[4][0].split("%", 1)[0]
                try:
                    ip = ipaddress.ip_address(address)
                except ValueError:
                    continue
                if ip.is_loopback or ip.is_unspecified:
                    continue
                found.setdefault("addresses-visible-to-python", set()).add(str(ip))
    except OSError:
        pass

    rows = []
    for name, addresses in sorted(found.items()):
        rows.append({
            "name": name,
            "type": "unknown",
            "addresses": sorted(addresses),
            "note": "Inventário básico da biblioteca padrão; não identifica com fiabilidade o tipo físico da interface nem todas as rotas.",
        })
    return rows


def discover_routes() -> tuple[list[dict[str, Any]], str | None]:
    """Read OS routing table when supported; never launch a scan."""
    commands: list[list[str]]
    if os.name == "nt":
        commands = [["route", "print", "-4"]]
    else:
        commands = [["ip", "-j", "route", "show"], ["ip", "route", "show"]]

    for command in commands:
        if shutil.which(command[0]) is None:
            continue
        try:
            proc = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if proc.returncode != 0:
            continue
        try:
            if command[1:3] == ["-j", "route"]:
                parsed = json.loads(proc.stdout)
                routes = []
                for route in parsed:
                    dst = route.get("dst")
                    if not dst or dst == "default":
                        continue
                    try:
                        network = ipaddress.ip_network(dst, strict=False)
                    except ValueError:
                        continue
                    if network.is_private:
                        routes.append({
                            "network": str(network),
                            "interface": route.get("dev"),
                            "source": route.get("prefsrc"),
                            "discovery_source": "ip-route",
                        })
                return routes, None
            if os.name == "nt":
                routes = parse_windows_routes(proc.stdout)
                return routes, None
            routes = parse_ip_route_text(proc.stdout)
            return routes, None
        except (ValueError, TypeError):
            continue
    return [], "Não foi possível obter a tabela de rotas com os comandos disponíveis."


def parse_windows_routes(output: str) -> list[dict[str, Any]]:
    """Parse IPv4 network/mask pairs from `route print -4` output."""
    routes: list[dict[str, Any]] = []
    in_table = False
    for line in output.splitlines():
        if ("Network Destination" in line and "Netmask" in line) or (
            "Destino de rede" in line and "M" in line
        ):
            in_table = True
            continue
        if not in_table:
            continue
        parts = line.split()
        if len(parts) < 4:
            if routes:
                break
            continue
        try:
            network = ipaddress.ip_network(f"{parts[0]}/{parts[1]}", strict=False)
        except ValueError:
            continue
        if network.is_private and network.prefixlen > 0:
            routes.append({
                "network": str(network),
                "gateway": parts[2],
                "interface_address": parts[3],
                "discovery_source": "route-print",
            })
    unique: dict[tuple[str, str], dict[str, Any]] = {}
    for route in routes:
        key = (route["network"], route.get("interface_address", ""))
        unique[key] = route
    return list(unique.values())


def parse_ip_route_text(output: str) -> list[dict[str, Any]]:
    routes = []
    for line in output.splitlines():
        parts = line.split()
        if not parts or parts[0] in {"default", "unreachable", "blackhole"}:
            continue
        try:
            network = ipaddress.ip_network(parts[0], strict=False)
        except ValueError:
            continue
        if not network.is_private:
            continue
        row: dict[str, Any] = {"network": str(network), "discovery_source": "ip-route"}
        if "dev" in parts:
            row["interface"] = parts[parts.index("dev") + 1]
        if "src" in parts:
            row["source"] = parts[parts.index("src") + 1]
        routes.append(row)
    return routes


def profiles_catalog() -> list[dict[str, Any]]:
    rows = []
    for name, meta in sorted(PROFILES.items(), key=lambda kv: kv[1]["order"]):
        rows.append({
            "profile": name,
            "order": meta["order"],
            "depth": meta["depth"],
            "pentest_phase": meta["pentest_phase"],
            "iso_27001": meta["iso_27001"],
            "allow_wide_16": meta["allow_wide_16"],
            "max_recommended_hosts": meta["max_recommended_hosts"],
            "default_timeout": meta["default_timeout"],
            "description": meta["description"],
        })
    return rows


def discover() -> dict[str, Any]:
    interfaces = discover_interfaces()
    routes, warning = discover_routes()
    gateways = sorted({
        r["gateway"]
        for r in routes
        if r.get("network") == "0.0.0.0/0" or (r.get("gateway") and r.get("gateway") != "0.0.0.0")
    })
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "status": "discovered",
        "timestamp": now_utc(),
        "nmap_available": find_nmap_executable() is not None,
        "interfaces": interfaces,
        "gateways_seen": gateways,
        "private_routes": routes,
        "suggested_targets": DEFAULT_SUGGESTIONS,
        "profiles_available": profiles_catalog(),
        "warnings": [warning] if warning else [],
        "note": "Redes descobertas ou sugeridas não são autorização para as analisar. Confirme o escopo com o responsável pela rede.",
    }


def effective_max_hosts(profile_name: str, requested_max: int) -> int:
    meta = PROFILES[profile_name]
    rec = int(meta["max_recommended_hosts"])
    # Se o usuário passou explicitamente --max-hosts maior que o padrão, respeita até o teto do perfil.
    if requested_max > MAX_HOSTS_DEFAULT:
        return min(requested_max, rec)
    if meta["allow_wide_16"]:
        return max(requested_max, min(MAX_HOSTS_WIDE_DISCOVERY, rec))
    return min(requested_max, rec)


def parse_targets(raw_targets: list[str], profile_name: str, requested_max_hosts: int) -> tuple[list[dict[str, Any]], list[str]]:
    effective_max = effective_max_hosts(profile_name, requested_max_hosts)
    meta = PROFILES[profile_name]
    resolved: list[dict[str, Any]] = []
    warnings: list[str] = []
    total = 0

    for raw in raw_targets:
        value = raw.strip()
        if not value:
            raise ValueError("Foi fornecido um alvo vazio.")
        try:
            if "-" in value and "/" not in value:
                first_text, last_text = value.split("-", 1)
                first = ipaddress.ip_address(first_text.strip())
                last = ipaddress.ip_address(last_text.strip())
                if first.version != 4 or last.version != 4 or int(last) < int(first):
                    raise ValueError(f"Intervalo IPv4 inválido: {value}")
                count = int(last) - int(first) + 1
                if count > effective_max:
                    raise ValueError(f"O intervalo {value} ({count} IPs) excede o limite de {effective_max} para o perfil '{profile_name}'.")
                addresses = [first + i for i in range(count)]
                if not all(address.is_private for address in addresses):
                    raise ValueError(f"O intervalo {value} deve conter apenas endereços IPv4 privados.")
                scope_kind = "single_host" if count == 1 else "ip_range"
                entry = {
                    "kind": "range",
                    "scope_kind": scope_kind,
                    "start": str(first),
                    "end": str(last),
                    "address_count": count,
                    "nmap_target": str(first) if count == 1 else value,
                }
            elif "/" in value:
                network = ipaddress.ip_network(value, strict=False)
                if network.version != 4 or not network.is_private:
                    raise ValueError(f"O alvo CIDR deve ser uma rede IPv4 privada: {value}")
                if network.prefixlen == 32:
                    ip_str = str(network.network_address)
                    addresses = [network.network_address]
                    count = 1
                    entry = {
                        "kind": "cidr_32",
                        "scope_kind": "single_host",
                        "cidr": f"{ip_str}/32",
                        "address": ip_str,
                        "address_count": 1,
                        "nmap_target": ip_str,
                    }
                else:
                    if network.prefixlen < 24 and not meta["allow_wide_16"]:
                        raise ValueError(
                            f"Bloco amplo {network} (/{network.prefixlen}) não permitido no perfil '{profile_name}'. "
                            f"Use 'ping-sweep' para descoberta em /16 ou fatie em /24 ou alvos únicos (/32 ou IP direto)."
                        )
                    count = network.num_addresses
                    if count > effective_max:
                        raise ValueError(f"A rede {network} ({count} endereços) excede o limite de {effective_max} para o perfil '{profile_name}'.")
                    addresses = list(network.hosts()) if network.prefixlen < 31 else list(network)
                    scope_kind = f"cidr_{network.prefixlen}"
                    entry = {
                        "kind": "cidr",
                        "scope_kind": scope_kind,
                        "network": str(network),
                        "prefixlen": network.prefixlen,
                        "address_count": count,
                        "nmap_target": str(network),
                    }
                    if network.prefixlen <= 16:
                        warnings.append(f"Escopo amplo {network} detectado: use descoberta discreta e fatie em /24 ou /32 para scans profundos.")
            else:
                address = ipaddress.ip_address(value)
                if address.version != 4 or not address.is_private:
                    raise ValueError(f"O alvo deve ser um endereço IPv4 privado: {value}")
                ip_str = str(address)
                addresses = [address]
                count = 1
                entry = {
                    "kind": "direct_ip",
                    "scope_kind": "single_host",
                    "address": ip_str,
                    "normalized_cidr": f"{ip_str}/32",
                    "address_count": 1,
                    "nmap_target": ip_str,
                }
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError) as exc:
            raise ValueError(f"Alvo inválido: {value}") from exc

        total += len(addresses)
        if total > effective_max:
            raise ValueError(f"Os alvos combinados ({total} hosts) excedem o limite de {effective_max} para o perfil '{profile_name}'.")
        resolved.append(entry)

    if not resolved:
        raise ValueError("Informe pelo menos um alvo.")
    return resolved, warnings


def parse_xml_hosts(xml_text: str) -> list[dict[str, Any]]:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise RuntimeError("Nmap não devolveu XML válido.") from exc

    hosts: list[dict[str, Any]] = []
    for host in root.findall("host"):
        status_node = host.find("status")
        addresses = [item.attrib for item in host.findall("address")]
        hostnames = [item.attrib.get("name") for item in host.findall("hostnames/hostname") if item.attrib.get("name")]
        ipv4 = next((item.get("addr") for item in addresses if item.get("addrtype") == "ipv4"), None)
        mac_node = next((item for item in addresses if item.get("addrtype") == "mac"), None)

        open_ports: list[dict[str, Any]] = []
        for port_el in host.findall("ports/port"):
            state_el = port_el.find("state")
            state_val = state_el.attrib.get("state", "unknown") if state_el is not None else "unknown"
            svc_el = port_el.find("service")
            svc_info = dict(svc_el.attrib) if svc_el is not None else {}

            script_hits: list[dict[str, str]] = []
            for scr_el in port_el.findall("script"):
                script_hits.append({
                    "id": scr_el.attrib.get("id", ""),
                    "output": scr_el.attrib.get("output", "").strip(),
                })

            open_ports.append({
                "port": int(port_el.attrib.get("portid", "0") or "0"),
                "protocol": port_el.attrib.get("protocol", "tcp"),
                "state": state_val,
                "reason": state_el.attrib.get("reason") if state_el is not None else None,
                "service": svc_info.get("name"),
                "product": svc_info.get("product"),
                "version": svc_info.get("version"),
                "extrainfo": svc_info.get("extrainfo"),
                "scripts": script_hits,
            })

        host_scripts: list[dict[str, str]] = []
        for scr_el in host.findall("hostscript/script"):
            host_scripts.append({
                "id": scr_el.attrib.get("id", ""),
                "output": scr_el.attrib.get("output", "").strip(),
            })

        hosts.append({
            "ipv4": ipv4,
            "mac": mac_node.get("addr") if mac_node is not None else None,
            "mac_vendor": mac_node.get("vendor") if mac_node is not None else None,
            "status": status_node.attrib.get("state", "unknown") if status_node is not None else "unknown",
            "reason": status_node.attrib.get("reason") if status_node is not None else None,
            "hostnames": hostnames,
            "addresses": addresses,
            "open_ports": open_ports,
            "open_port_count": len(open_ports),
            "host_scripts": host_scripts,
        })

    return hosts


def run_nmap_scan(
    targets: list[str],
    profile_name: str,
    requested_max_hosts: int,
    timeout: int | None,
) -> dict[str, Any]:
    if profile_name not in PROFILES:
        raise ValueError(f"Perfil desconhecido: {profile_name}. Disponíveis: {', '.join(PROFILES.keys())}")
    if profile_name == "discover":
        return discover()

    nmap_path = find_nmap_executable()
    if not nmap_path:
        raise RuntimeError("Nmap não encontrado no PATH nem nos caminhos padrão do Windows.")

    meta = PROFILES[profile_name]
    parsed_targets, scope_warnings = parse_targets(targets, profile_name, requested_max_hosts)
    nmap_targets = [item["nmap_target"] for item in parsed_targets]

    is_wide_16 = any(item.get("prefixlen") is not None and item.get("prefixlen") <= 16 for item in parsed_targets)
    base_args = list(meta["wide_16_args"]) if (is_wide_16 and meta.get("wide_16_args")) else list(meta["nmap_args"])
    effective_timeout = int(timeout) if timeout is not None else int(meta["default_timeout"])
    if is_wide_16 and timeout is None:
        effective_timeout = max(effective_timeout, 300)

    argv = [nmap_path, *base_args, "-oX", "-", *nmap_targets]
    completed = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=effective_timeout,
        check=False,
    )
    if completed.returncode not in (0, 1):
        detail = completed.stderr.strip()[-2000:]
        raise RuntimeError(f"Nmap terminou com código {completed.returncode}: {detail}")

    hosts = parse_xml_hosts(completed.stdout)
    total_open_ports = sum(h["open_port_count"] for h in hosts)

    warnings = list(scope_warnings)
    warnings.append("Varredura discreta (-n e timing controlado) pode não detectar hosts offline ou que bloqueiem probes.")

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "status": "completed",
        "timestamp": now_utc(),
        "compliance": {
            "framework": "ISO/IEC 27001:2022",
            "controls": meta["iso_27001"],
            "pentest_phase": meta["pentest_phase"],
        },
        "scan": {
            "profile": profile_name,
            "depth": meta["depth"],
            "targets": parsed_targets,
            "nmap_arguments": [*base_args, "-oX", "-"],
            "timeout_seconds": effective_timeout,
            "authorization_confirmed": True,
        },
        "summary": {
            "hosts_reported": len(hosts),
            "up": sum(host["status"] == "up" for host in hosts),
            "total_open_ports": total_open_ports,
        },
        "hosts": hosts,
        "warnings": warnings,
    }


def positive_int(value: str) -> int:
    try:
        result = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Tem de ser um número inteiro.") from exc
    if result <= 0:
        raise argparse.ArgumentTypeError("Tem de ser maior que zero.")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Descoberta e enumeração controlada com Nmap (10 perfis, discreto -> deep).")
    subparsers = parser.add_subparsers(dest="mode", required=True)

    subparsers.add_parser("discover", help="Lista redes privadas/rotas conhecidas e os 10 perfis; não executa scans.")
    subparsers.add_parser("profiles", help="Lista os 10 perfis disponíveis, fases de pentest e controles ISO 27001:2022.")

    scan_parser = subparsers.add_parser("scan", help="Executa scan controlado em IP direto, /32, range, /24 ou /16.")
    scan_parser.add_argument("--target", action="append", required=True, help="IPv4 direto, /32, CIDR (/24, /16) ou intervalo START-END; pode repetir.")
    scan_parser.add_argument("--profile", choices=list(PROFILES.keys()), default="ping-sweep", help="Perfil de consulta (padrão: ping-sweep).")
    scan_parser.add_argument("--max-hosts", type=positive_int, default=MAX_HOSTS_DEFAULT, help="Limite combinado de endereços (padrão: 256; /16 em ping-sweep ajusta automaticamente).")
    scan_parser.add_argument("--timeout", type=positive_int, default=None, help="Timeout máximo em segundos (se omitido, usa o padrão do perfil).")
    scan_parser.add_argument("--confirm-authorized", action="store_true", help="Confirma que tens autorização para verificar estes alvos.")

    args = parser.parse_args()
    if args.mode == "discover":
        return emit(discover())
    if args.mode == "profiles":
        return emit({
            "schema_version": SCHEMA_VERSION,
            "ok": True,
            "status": "profiles",
            "timestamp": now_utc(),
            "framework": "ISO/IEC 27001:2022",
            "profiles": profiles_catalog(),
        })
    if not args.confirm_authorized:
        return emit(error_payload("Scan bloqueado: confirma autorização com --confirm-authorized.", "authorization_required"), 2)
    try:
        return emit(run_nmap_scan(args.target, args.profile, args.max_hosts, args.timeout))
    except (ValueError, RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        return emit(error_payload(str(exc), "scan_failed"), 1)


if __name__ == "__main__":
    raise SystemExit(main())