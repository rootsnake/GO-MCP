import argparse
import json
import socket
import ssl
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]


def inspect_tls(hostname: str, port: int = 443, timeout: float = 6.0) -> dict:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                days_left = None
                if not_after:
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp_dt - datetime.now(timezone.utc)).days
                return {
                    "valid": True,
                    "tls_version": ssock.version(),
                    "not_after": not_after,
                    "days_remaining": days_left,
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                }
    except Exception as exc:
        return {"valid": False, "error": str(exc)}


def inspect_http(url: str, timeout: float = 8.0) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "AUTOM-SecValidator/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            hdrs = {k: v for k, v in resp.headers.items()}
            lower_map = {k.lower(): v for k, v in hdrs.items()}
            present = {h: lower_map.get(h.lower()) for h in SECURITY_HEADERS if h.lower() in lower_map}
            missing = [h for h in SECURITY_HEADERS if h.lower() not in lower_map]
            return {
                "reachable": True,
                "status_code": resp.status,
                "final_url": resp.geturl(),
                "server_header": lower_map.get("server"),
                "present_security_headers": present,
                "missing_security_headers": missing,
            }
    except Exception as exc:
        return {"reachable": False, "error": str(exc)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Valida TLS e headers HTTP de seguranca em URLs autorizadas.")
    parser.add_argument("--url", action="append", required=True, help="URL alvo (pode repetir --url)")
    parser.add_argument("--out", default=r"C:\AUTOM\test-output\external_sec_check.json", help="JSON de saida")
    args = parser.parse_args()

    results = []
    for target in args.url:
        parsed = urlparse(target if "://" in target else f"https://{target}")
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        tls_info = inspect_tls(host, port) if parsed.scheme == "https" and host else {"valid": None, "note": "Nao HTTPS"}
        http_info = inspect_http(parsed.geturl())
        results.append({
            "target": parsed.geturl(),
            "host": host,
            "tls": tls_info,
            "http": http_info,
        })

    payload = {
        "tool": "external_sec_validate",
        "status": "success",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "targets_checked": len(results),
            "tls_valid_count": sum(1 for r in results if r["tls"].get("valid") is True),
        },
        "results": results,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"JSON salvo em: {out_path} | Alvos validados: {len(results)}")


if __name__ == "__main__":
    main()