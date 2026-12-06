import argparse
import ipaddress
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def classify_exposure(addr: str) -> tuple[int, str]:
    clean = (addr or "").strip().strip("[]")
    if clean in {"0.0.0.0", "::", "*"}:
        return (1, "all_interfaces")
    if clean in {"127.0.0.1", "::1"} or clean.startswith("127."):
        return (3, "localhost_only")
    try:
        ip_obj = ipaddress.ip_address(clean)
        if ip_obj.is_private:
            return (2, "private_lan")
        if ip_obj.is_loopback:
            return (3, "localhost_only")
    except ValueError:
        pass
    return (2, "specific_ip")


def get_docker_port_map() -> dict[int, dict]:
    """Mapeia porta do host -> informacoes do container/stack via 'docker ps'."""
    port_map: dict[int, dict] = {}
    try:
        proc = subprocess.run(
            ["docker", "ps", "--format", "{{json .}}"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return port_map

        for line in proc.stdout.strip().splitlines():
            try:
                c = json.loads(line)
            except json.JSONDecodeError:
                continue

            name = c.get("Names") or "container"
            image = c.get("Image") or ""
            labels_raw = c.get("Labels") or ""
            stack = ""
            for part in labels_raw.split(","):
                if part.strip().startswith("com.docker.compose.project="):
                    stack = part.split("=", 1)[1].strip()
                    break

            # Exemplo de Ports no docker ps: "0.0.0.0:5121->5121/tcp, :::5121->5121/tcp"
            ports_str = c.get("Ports") or ""
            for token in ports_str.split(","):
                token = token.strip()
                if "->" not in token:
                    continue
                host_part = token.split("->", 1)[0]
                if ":" in host_part:
                    host_port_str = host_part.rsplit(":", 1)[1]
                    try:
                        hport = int(host_port_str)
                        port_map[hport] = {
                            "container_name": name,
                            "stack": stack or "standalone",
                            "image": image,
                        }
                    except ValueError:
                        continue
    except Exception:
        pass
    return port_map


def normalize_ports(raw: dict, docker_ports: dict[int, dict]) -> dict:
    listen_grouped: dict[tuple, dict] = {}
    est_grouped: dict[tuple, dict] = {}

    for c in raw.get("connections", []):
        state = c.get("state", "")
        proc = c.get("process_name") or "unknown"
        pid = c.get("pid")
        lport = int(c.get("local_port") or 0)
        laddr = c.get("local_address") or ""
        proto = "IPv6" if ":" in laddr else "IPv4"

        if state == "Listen":
            docker_info = docker_ports.get(lport)
            is_docker = docker_info is not None or proc.lower() in {
                "com.docker.backend",
                "dockerd",
                "vpnkit",
                "wslhost",
            }
            source_type = "docker_container" if is_docker else "windows_host"
            container_name = docker_info["container_name"] if docker_info else None
            stack_name = docker_info["stack"] if docker_info else None
            service_label = container_name or (proc if proc != "unknown" else f"windows-pid-{pid}")

            key = (source_type, lport, service_label, pid)
            prio, exposure = classify_exposure(laddr)

            if key not in listen_grouped:
                listen_grouped[key] = {
                    "source_type": source_type,
                    "port": lport,
                    "service_label": service_label,
                    "container_name": container_name,
                    "stack": stack_name,
                    "process": proc,
                    "pid": pid,
                    "exposure": exposure,
                    "exposure_priority": prio,
                    "addresses": [laddr],
                    "protocols": [proto],
                }
            else:
                item = listen_grouped[key]
                if laddr not in item["addresses"]:
                    item["addresses"].append(laddr)
                if proto not in item["protocols"]:
                    item["protocols"].append(proto)
                if prio < item["exposure_priority"]:
                    item["exposure_priority"] = prio
                    item["exposure"] = exposure
        else:
            raddr = c.get("remote_address") or ""
            rport = int(c.get("remote_port") or 0)
            key = (proc, raddr, rport)
            if key not in est_grouped:
                est_grouped[key] = {
                    "process": proc,
                    "remote_address": raddr,
                    "remote_port": rport,
                    "local_ports": [lport],
                    "connections_count": 1,
                }
            else:
                item = est_grouped[key]
                item["connections_count"] += 1
                if lport not in item["local_ports"]:
                    item["local_ports"].append(lport)

    clean_listen = sorted(
        listen_grouped.values(),
        key=lambda x: (x["exposure_priority"], x["source_type"], x["port"], x["service_label"]),
    )
    for item in clean_listen:
        item.pop("exposure_priority", None)

    docker_listen = [x for x in clean_listen if x["source_type"] == "docker_container"]
    windows_listen = [x for x in clean_listen if x["source_type"] == "windows_host"]

    clean_est = sorted(
        est_grouped.values(),
        key=lambda x: (-x["connections_count"], x["process"], x["remote_address"]),
    )

    return {
        "tool": "showports",
        "status": "success",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "raw_total": len(raw.get("connections", [])),
            "clean_listen_ports": len(clean_listen),
            "docker_listen_ports": len(docker_listen),
            "windows_listen_ports": len(windows_listen),
            "exposed_all_interfaces": sum(1 for x in clean_listen if x["exposure"] == "all_interfaces"),
            "clean_established_groups": len(clean_est),
        },
        "docker_ports": docker_listen,
        "windows_ports": windows_listen,
        "listen_ports": clean_listen,
        "established_groups": clean_est,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Separa portas de Container Docker vs Windows Host em JSON.")
    parser.add_argument("--in", dest="in_path", default=r"C:\AUTOM\test-output\ListenPorts.json", help="JSON bruto de portas")
    parser.add_argument("--out", dest="out_path", default=r"C:\AUTOM\test-output\ui_ready\ports.json", help="JSON limpo para o Go")
    args = parser.parse_args()

    in_file = Path(args.in_path)
    if not in_file.exists():
        raise SystemExit(f"ERRO: Arquivo nao encontrado: {in_file}")

    raw = json.loads(in_file.read_text(encoding="utf-8-sig"))
    docker_ports = get_docker_port_map()
    clean = normalize_ports(raw, docker_ports)

    out_file = Path(args.out_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(clean, indent=2, ensure_ascii=False), encoding="utf-8")

    s = clean["summary"]
    print(f"UI Ready salvo em: {out_file} | Docker: {s['docker_listen_ports']} | Windows Host: {s['windows_listen_ports']}")

    print("\n=== CONTAINER / DOCKER ===")
    for item in clean["docker_ports"]:
        stack_txt = f" [stack: {item['stack']}]" if item.get("stack") else ""
        print(f"  [{item['exposure']}] :{item['port']} -> {item['service_label']}{stack_txt}")

    print("\n=== LOCAL WINDOWS HOST (top 15) ===")
    for item in clean["windows_ports"][:15]:
        print(f"  [{item['exposure']}] :{item['port']} -> {item['process']} (PID {item['pid']})")


if __name__ == "__main__":
    main()