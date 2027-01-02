#!/usr/bin/env python3
"""Converte o JSON de Audit-Supabase-v2.py num documento Markdown organizado."""
import argparse
import json
from datetime import datetime
from pathlib import Path


def esc(value):
    if value is None:
        return "—"
    return str(value).replace("|", "\\|").replace("\n", " ").replace("`", "\\`")


def table(headers, rows):
    if not rows:
        return "_Sem registos._\n"
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(esc(v) for v in row) + " |" for row in rows]
    return "\n".join(lines) + "\n"


def main():
    p = argparse.ArgumentParser(description="Gera documentação Markdown a partir do JSON Supabase.")
    p.add_argument("--in", dest="input", default=r"C:\AUTOM\test-output\supabase_database_audit.json", help="JSON da auditoria")
    p.add_argument("--out", default=r"C:\AUTOM\test-output\supabase_database_map.md", help="Markdown gerado")
    args = p.parse_args()
    source = Path(args.input)
    if not source.exists():
        raise SystemExit(f"JSON não encontrado: {source}")
    data = json.loads(source.read_text(encoding="utf-8"))
    summary = data.get("summary", {})
    objects = data.get("objects", [])
    findings = data.get("findings", [])
    lines = [
        "# Mapa da base de dados Supabase", "",
        f"> Gerado em: {datetime.now().astimezone().isoformat(timespec='seconds')}  ",
        f"> Auditoria de origem: `{source}`  ",
        "> Âmbito: " + ("todos os schemas não internos" if data.get("scope", {}).get("all_non_system_schemas") else f"schema `{data.get('scope', {}).get('requested_schema', 'public')}`"),
        "", "## 1. Resumo executivo", "",
        f"- Base: **{data.get('connection', {}).get('database', '—')}**; servidor: `{data.get('connection', {}).get('server_version', '—')}`.",
        f"- Objectos inventariados: **{summary.get('objects', len(objects))}**; tabelas/partições: **{summary.get('tables_and_partitions', '—')}**; views: **{summary.get('views', '—')}**.",
        f"- Tabelas sem RLS: **{len(summary.get('rls_disabled_tables', []))}**.",
        f"- Tabelas com escrita concedida a `anon`: **{len(summary.get('anon_write_access', []))}**.",
        f"- Findings: **{summary.get('findings_by_severity', {}).get('HIGH', 0)} HIGH**, **{summary.get('findings_by_severity', {}).get('REVIEW', 0)} REVIEW**, **{summary.get('findings_by_severity', {}).get('INFO', 0)} INFO**.",
        "", "Este documento descreve metadados e permissões; não inclui linhas/dados das tabelas.",
        "", "### Alertas prioritários", ""
    ]
    if findings:
        lines.append(table(["Nível", "Objecto", "Observação"], [[f.get("severity"), f.get("object"), f.get("finding")] for f in findings]))
    else:
        lines.append("_Não foram gerados findings automáticos._\n")
    lines += ["## 2. Inventário por schema e tipo", ""]
    group = {}
    for obj in objects:
        group.setdefault(obj.get("schema_name", "(sem schema)"), {}).setdefault(obj.get("object_type", "objecto"), []).append(obj)
    if not group:
        lines.append("_Nenhum objecto no âmbito._\n")
    for schema, types in sorted(group.items()):
        lines += [f"### Schema `{schema}`", ""]
        for typ, members in sorted(types.items()):
            lines.append(f"**{typ} ({len(members)}):** " + ", ".join(f"`{x.get('object_name')}`" for x in members) + "  ")
        lines.append("")
    lines += ["## 3. Mapa detalhado dos objectos", ""]
    for obj in sorted(objects, key=lambda x: (x.get("schema_name", ""), x.get("object_name", ""))):
        name = f"{obj.get('schema_name')}.{obj.get('object_name')}"
        lines += [f"### {name}", "", f"- Tipo: **{obj.get('object_type', '—')}**; proprietário: `{esc(obj.get('owner'))}`.",
                  f"- RLS: **{'activo' if obj.get('rls_enabled') else 'desactivado/não aplicável'}**; FORCE RLS: **{'sim' if obj.get('rls_forced') else 'não'}**; linhas estimadas: {esc(obj.get('estimated_rows'))}."]
        if obj.get("comment"):
            lines.append(f"- Comentário: {esc(obj['comment'])}.")
        lines += ["", "#### Colunas", "", table(["#", "Coluna", "Tipo", "NULL?", "Default", "Comentário"], [[c.get("ordinal_position"), c.get("column_name"), c.get("data_type"), "sim" if c.get("is_nullable") else "não", c.get("default_expression"), c.get("comment")] for c in obj.get("columns", [])])]
        effective = obj.get("effective_privileges", {})
        lines += ["#### Permissões efectivas", "", table(["Papel", "SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"], [[role] + ["sim" if privs.get(k) else "não" for k in ("select", "insert", "update", "delete", "truncate", "references", "trigger")] for role, privs in effective.items()])]
        lines += ["#### Grants", "", table(["Concedido a", "Privilégio", "Grantable", "Grantor"], [[g.get("grantee"), g.get("privilege_type"), "sim" if g.get("is_grantable") else "não", g.get("grantor")] for g in obj.get("grants", [])])]
        lines += ["#### Políticas RLS", "", table(["Nome", "Comando", "Modo", "Papéis", "USING", "WITH CHECK"], [[x.get("policy_name"), x.get("command"), x.get("policy_mode"), ", ".join(x.get("target_roles") or []), x.get("using_expression"), x.get("with_check_expression")] for x in obj.get("policies", [])])]
        lines += ["#### Relações e constraints", "", table(["Nome", "Tipo", "Definição", "Referência"], [[c.get("constraint_name"), c.get("type"), c.get("definition"), f"{c.get('referenced_schema')}.{c.get('referenced_table')}" if c.get("referenced_table") else "—"] for c in obj.get("constraints", [])])]
        lines += ["#### Índices", "", table(["Índice", "Primary", "Único", "Válido", "Definição"], [[i.get("index_name"), "sim" if i.get("is_primary") else "não", "sim" if i.get("is_unique") else "não", "sim" if i.get("is_valid") else "não", i.get("definition")] for i in obj.get("indexes", [])]), ""]
    lines += ["## 4. Rotinas (funções e procedimentos)", ""]
    routines = data.get("routines", [])
    if routines:
        lines.append(table(["Schema", "Rotina", "Tipo", "Argumentos", "Security definer", "anon EXECUTE", "authenticated EXECUTE", "Retorno"], [[r.get("schema_name"), r.get("routine_name"), r.get("routine_type"), r.get("arguments"), "sim" if r.get("security_definer") else "não", "sim" if r.get("anon_execute") else "não", "sim" if r.get("authenticated_execute") else "não", r.get("return_type")] for r in routines]))
    else:
        lines.append("_Sem rotinas no âmbito ou papéis não disponíveis._\n")
    lines += ["## 5. Próximas verificações de administração", "", "- Confirmar que cada tabela exposta a `anon` é necessária para a aplicação.",
              "- Rever manualmente as políticas permissivas e expressões `USING`/`WITH CHECK`.",
              "- Investigar tabelas sem RLS, grants de escrita e funções `SECURITY DEFINER`.",
              "- Documentar o propósito funcional e a classificação dos dados de cada tabela.",
              "- Repetir a auditoria após alterações de schema, grants ou políticas.",
              "", "## 6. Limitações", ""]
    lines += [f"- {x}" for x in data.get("limitations", [])]
    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Markdown salvo em: {target}")
    print(f"Objectos documentados: {len(objects)} | Findings incluídos: {len(findings)}")


if __name__ == "__main__":
    main()
