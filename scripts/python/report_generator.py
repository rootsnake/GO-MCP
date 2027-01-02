import argparse
import json
from datetime import datetime
from pathlib import Path

EVENT_CATALOG = {
    "10016": {
        "title": "Permissão DCOM (DistributedCOM)",
        "severity": "NOISE",
        "meaning": (
            "Aviso comum de permissão Local Activation em componente COM no Windows. "
            "Na maioria das vezes é ruído benigno do sistema e não exige ação, salvo se "
            "houver falha funcional associada."
        ),
    },
    "4096": {
        "title": "VBScript Deprecation Alert",
        "severity": "INFO",
        "meaning": "Aviso informativo sobre uso ou descontinuação de VBScript no ambiente.",
    },
    "4625": {
        "title": "Falha de Logon (Account Failed to Log On)",
        "severity": "SECURITY",
        "meaning": (
            "Tentativa de autenticação rejeitada. Volume elevado pode indicar tentativa de "
            "força bruta, credencial expirada ou serviço com senha desatualizada."
        ),
    },
    "4672": {
        "title": "Privilégios Especiais Atribuídos (Admin Logon)",
        "severity": "AUDIT",
        "meaning": (
            "Sessão iniciada com privilégios administrativos. Comum em tarefas elevadas, "
            "mas relevante para trilha de auditoria."
        ),
    },
    "4688": {
        "title": "Criação de Novo Processo",
        "severity": "AUDIT",
        "meaning": "Registra criação de processo; útil para correlacionar execução de scripts/ferramentas.",
    },
    "5007": {
        "title": "Alteração de Configuração do Windows Defender",
        "severity": "SECURITY",
        "meaning": (
            "Configuração do Microsoft Defender foi alterada. Validar se foi política/atualização "
            "legítima ou desativação de proteção."
        ),
    },
    "1116": {
        "title": "Detecção de Ameaça / Malware (Defender)",
        "severity": "HIGH",
        "meaning": "Microsoft Defender detectou item potencialmente malicioso ou indesejado.",
    },
    "1117": {
        "title": "Ação Tomada em Detecção (Defender)",
        "severity": "SECURITY",
        "meaning": "Microsoft Defender executou ação (quarentena, bloqueio ou remoção) sobre detecção.",
    },
    "7031": {
        "title": "Serviço Encerrado Inesperadamente",
        "severity": "HIGH",
        "meaning": "Serviço do Windows caiu de forma inesperada e acionou ação de recuperação.",
    },
    "7034": {
        "title": "Serviço Encerrou sem Aviso",
        "severity": "HIGH",
        "meaning": "Serviço encerrou abruptamente; investigar estabilidade do componente.",
    },
}


def load_json(file_path):
    if not file_path:
        return {}

    path = Path(file_path)
    if not path.exists():
        return {}

    with path.open("r", encoding="utf-8-sig", errors="replace") as file:
        return json.load(file)


def count_events(system_events, security_events):
    combined_counts = {}
    by_source = {
        "system": {},
        "security": {},
    }

    for ev in system_events.get("Events", []) or []:
        eid = str(ev.get("EventID", "Unknown"))
        combined_counts[eid] = combined_counts.get(eid, 0) + 1
        by_source["system"][eid] = by_source["system"].get(eid, 0) + 1

    for ev in security_events.get("Events", []) or []:
        eid = str(ev.get("EventID", "Unknown"))
        combined_counts[eid] = combined_counts.get(eid, 0) + 1
        by_source["security"][eid] = by_source["security"].get(eid, 0) + 1

    return combined_counts, by_source


def analyze_findings(support, security, security_events, combined_counts):
    findings = []

    memory = support.get("MemoryUsedPercent")
    if isinstance(memory, (int, float)) and memory >= 90:
        findings.append({
            "source": "SUPPORT",
            "severity": "HIGH",
            "finding": f"Uso elevado de memória: {memory}%",
        })

    for disk in support.get("Disks", []) or []:
        used = disk.get("UsedPercent")
        if isinstance(used, (int, float)) and used >= 90:
            findings.append({
                "source": "SUPPORT",
                "severity": "HIGH",
                "finding": f"Disco {disk.get('Drive')} com {used}% de utilização",
            })

    defender = security.get("Defender", {}) or {}
    if defender.get("RealTimeProtectionEnabled") is False:
        findings.append({
            "source": "SECURITY",
            "severity": "HIGH",
            "finding": "Proteção em tempo real desativada",
        })

    for profile in security.get("Firewall", []) or []:
        if profile.get("Enabled") is False:
            findings.append({
                "source": "SECURITY",
                "severity": "HIGH",
                "finding": f"Firewall desativado: {profile.get('Name')}",
            })

    for item in security.get("SignatureFindings", []) or []:
        status = item.get("SignatureStatus")
        if status not in ("Valid", "Unavailable"):
            findings.append({
                "source": "SECURITY",
                "severity": "REVIEW",
                "finding": f"Assinatura requer investigação: {item.get('Process')} - {status}",
            })

    if combined_counts.get("4625", 0) >= 5:
        findings.append({
            "source": "SECURITY",
            "severity": "REVIEW",
            "finding": f"{combined_counts['4625']} eventos de logon malsucedido encontrados",
        })

    return findings


def generate_report(support, security, system_events, security_events, ticket_id):
    hostname = (
        support.get("Hostname")
        or security.get("Hostname")
        or system_events.get("Hostname")
        or security_events.get("Hostname")
        or "unknown"
    )

    combined_counts, by_source = count_events(system_events, security_events)
    findings = analyze_findings(support, security, security_events, combined_counts)
    timestamp = datetime.now().astimezone().isoformat()

    sys_events_list = system_events.get("Events", []) or []
    sec_events_list = security_events.get("Events", []) or []

    lines = [
        "# Endpoint Health & Security Triage",
        "",
        "## Identificação",
        "",
        f"- Ticket: {ticket_id}",
        f"- Hostname: {hostname}",
        f"- Data: {timestamp}",
        "- Modo: Read-only",
        "",
        "## Resumo",
        "",
        f"- Alertas identificados: {len(findings)}",
        f"- Eventos de sistema/aplicação: {len(sys_events_list)}",
        f"- Eventos de segurança: {len(sec_events_list)}",
        f"- Total de eventos consolidados: {len(sys_events_list) + len(sec_events_list)}",
        "",
        "## Alertas identificados",
        "",
    ]

    if findings:
        for item in findings:
            lines.append(f"- [{item['severity']}] [{item['source']}] {item['finding']}")
    else:
        lines.append("Nenhum alerta automático identificado pelos critérios configurados.")

    lines.extend([
        "",
        "## Contagem de eventos por ID e significado",
        "",
        "| EventID | Qtd Total | System/App | Security | Classificação | O que representa |",
        "| --- | ---: | ---: | ---: | --- | --- |",
    ])

    if combined_counts:
        sorted_ids = sorted(
            combined_counts.keys(),
            key=lambda k: (-combined_counts[k], k),
        )
        for eid in sorted_ids:
            total_c = combined_counts[eid]
            sys_c = by_source["system"].get(eid, 0)
            sec_c = by_source["security"].get(eid, 0)
            meta = EVENT_CATALOG.get(eid)
            if meta:
                sev = meta["severity"]
                desc = f"**{meta['title']}** — {meta['meaning']}"
            else:
                sev = "UNMAPPED"
                desc = "Evento não catalogado ainda; conferir mensagem bruta para contexto."
            lines.append(f"| `{eid}` | {total_c} | {sys_c} | {sec_c} | {sev} | {desc} |")
    else:
        lines.append("| - | 0 | 0 | 0 | - | Nenhum evento retornado. |")

    sections = [
        ("Support Diagnostic", support),
        ("Security Diagnostic", security),
        ("System Events", system_events),
        ("Security Events", security_events),
    ]

    for title, data in sections:
        lines.extend([
            "",
            f"## {title}",
            "",
            "```json",
            json.dumps(data, indent=2, ensure_ascii=False),
            "```",
        ])

    lines.extend([
        "",
        "## Próximas ações",
        "",
        "- Validar os achados com o responsável pelo endpoint.",
        "- Correlacionar eventos com o horário do incidente.",
        "- Investigar indicadores que exigem revisão.",
        "- Não executar remediações sem autorização.",
        "",
        "## Limitações",
        "",
        "- Alertas são indicadores, não confirmação de incidente.",
        "- Ausência de eventos não comprova ausência de ameaça.",
        "- A coleta depende das permissões e auditorias do Windows.",
        "",
    ])

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Gerador de relatório Endpoint Triage")
    parser.add_argument("--support", required=True)
    parser.add_argument("--security", required=True)
    parser.add_argument("--system-events")
    parser.add_argument("--security-events")
    parser.add_argument("--ticket", default="N/A")
    parser.add_argument("--output", default="endpoint_triage_report.md")

    args = parser.parse_args()

    support = load_json(args.support)
    security = load_json(args.security)
    system_events = load_json(args.system_events)
    security_events = load_json(args.security_events)

    report = generate_report(
        support,
        security,
        system_events,
        security_events,
        args.ticket,
    )

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report, encoding="utf-8")

    print(json.dumps({
        "status": "success",
        "report": str(output_path.resolve()),
        "hostname": (
            support.get("Hostname")
            or security.get("Hostname")
            or system_events.get("Hostname")
            or "unknown"
        ),
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()