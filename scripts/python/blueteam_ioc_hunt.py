import argparse
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path

IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_REGEX = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}\b")


def is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_unspecified)
    except ValueError:
        return False


def load_iocs(ioc_file: Path | None) -> tuple[set[str], set[str]]:
    bad_ips: set[str] = set()
    bad_domains: set[str] = set()
    if not ioc_file or not ioc_file.exists():
        return bad_ips, bad_domains
    for raw in ioc_file.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip().lower()
        if not line or line.startswith("#"):
            continue
        try:
            ipaddress.ip_address(line)
            bad_ips.add(line)
        except ValueError:
            bad_domains.add(line)
    return bad_ips, bad_domains


def main() -> None:
    parser = argparse.ArgumentParser(description="Correlaciona observaveis de JSONs locais contra IOCs.")
    parser.add_argument("--input-dir", default=r"C:\AUTOM\test-output", help="Pasta com JSONs das coletas")
    parser.add_argument("--ioc-file", default=r"C:\AUTOM\iocs.txt", help="Arquivo opcional de IOCs (1 IP/dominio por linha)")
    parser.add_argument("--out", default=r"C:\AUTOM\test-output\blueteam_ioc_report.json", help="JSON de saida")
    args = parser.parse_args()

    in_dir = Path(args.input_dir)
    bad_ips, bad_domains = load_iocs(Path(args.ioc_file))

    observed_public_ips: dict[str, set[str]] = {}
    observed_domains: dict[str, set[str]] = {}
    scanned_files = []

    if in_dir.exists():
        for jf in sorted(in_dir.glob("*.json")):
            if jf.name == Path(args.out).name:
                continue
            scanned_files.append(jf.name)
            text = jf.read_text(encoding="utf-8", errors="ignore")
            for ip in set(IP_REGEX.findall(text)):
                if is_public_ip(ip):
                    observed_public_ips.setdefault(ip, set()).add(jf.name)
            for dom in set(d.lower() for d in DOMAIN_REGEX.findall(text)):
                if dom.endswith(".json") or dom.endswith(".ps1") or dom.endswith(".py") or dom.endswith(".exe"):
                    continue
                observed_domains.setdefault(dom, set()).add(jf.name)

    matched_ips = [
        {"indicator": ip, "type": "ip", "severity": "high", "sources": sorted(list(srcs))}
        for ip, srcs in observed_public_ips.items()
        if ip in bad_ips
    ]
    matched_domains = [
        {"indicator": dom, "type": "domain", "severity": "high", "sources": sorted(list(srcs))}
        for dom, srcs in observed_domains.items()
        if dom in bad_domains
    ]

    payload = {
        "tool": "blueteam_ioc_correlate",
        "status": "success",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "files_scanned": len(scanned_files),
            "unique_public_ips_observed": len(observed_public_ips),
            "unique_domains_observed": len(observed_domains),
            "ioc_feed_loaded": len(bad_ips) + len(bad_domains) > 0,
            "ioc_matches_count": len(matched_ips) + len(matched_domains),
        },
        "matches": matched_ips + matched_domains,
        "top_public_ips": [
            {"ip": ip, "seen_in": sorted(list(srcs))}
            for ip, srcs in sorted(observed_public_ips.items())[:50]
        ],
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"JSON salvo em: {out_path} | Arquivos lidos: {len(scanned_files)} | Matches IOC: {payload['summary']['ioc_matches_count']}")


if __name__ == "__main__":
    main()