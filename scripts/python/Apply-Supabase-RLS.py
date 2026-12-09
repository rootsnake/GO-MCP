import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import psycopg

UNSUPPORTED_PSYCOPG_PARAMS = {"pgbouncer", "connection_limit", "pool_timeout"}


def load_env_file() -> None:
    candidates = [
        Path(__file__).resolve().parent / "config.env",
        Path(__file__).resolve().parent / ".env",
        Path(__file__).resolve().parent.parent / "config.env",
        Path(r"C:\AUTOM\config.env"),
        Path(r"C:\AUTOM\.env"),
    ]
    for env_path in candidates:
        if env_path.exists():
            for raw_line in env_path.read_text(encoding="utf-8-sig").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip().strip('"').strip("'")
                os.environ.setdefault(key, val)
            break


def sanitize_db_url(db_url: str) -> str:
    parsed = urlparse(db_url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    for param in UNSUPPORTED_PSYCOPG_PARAMS:
        query.pop(param, None)
    if ("supabase.co" in parsed.netloc or "pooler.supabase.com" in parsed.netloc) and "sslmode" not in query:
        query["sslmode"] = "require"
    return urlunparse(parsed._replace(query=urlencode(query)))


def quote_ident(ident: str) -> str:
    return '"' + ident.replace('"', '""') + '"'


def build_plan(audit_data: dict, schema: str, enable_rls: bool, create_default_policy: bool) -> list[dict]:
    plan = []
    for tbl in audit_data.get("tables", []):
        tname = tbl.get("table_name")
        if not tname:
            continue
        rls_enabled = bool(tbl.get("rls_enabled"))
        policy_count = int(tbl.get("policy_count") or 0)
        q_table = f"{quote_ident(schema)}.{quote_ident(tname)}"

        if enable_rls and not rls_enabled:
            plan.append({
                "table": tname,
                "action": "enable_rls",
                "risk": "medium",
                "sql": f"ALTER TABLE {q_table} ENABLE ROW LEVEL SECURITY;",
                "reason": "Tabela sem RLS habilitado.",
            })

        if create_default_policy and policy_count == 0:
            pol_name = f"authenticated_owner_policy_{tname}"[:63]
            plan.append({
                "table": tname,
                "action": "create_policy_template",
                "risk": "high_review_required",
                "sql": (
                    f"-- REVISAR REGRA DE NEGOCIO ANTES DE APLICAR:\n"
                    f"CREATE POLICY {quote_ident(pol_name)} ON {q_table}\n"
                    f"  FOR ALL TO authenticated\n"
                    f"  USING (true)\n"
                    f"  WITH CHECK (true);"
                ),
                "reason": "Tabela sem policies; ajuste USING/WITH CHECK conforme regra de ownership/role.",
            })
    return plan


def main() -> None:
    parser = argparse.ArgumentParser(description="Planeja ou aplica RLS no Supabase em dry_run por padrao.")
    parser.add_argument(
        "--audit-json",
        default=r"C:\AUTOM\test-output\supabase_rls_audit.json",
        help="JSON gerado pelo Audit-Supabase.py",
    )
    parser.add_argument(
        "--out",
        default=r"C:\AUTOM\test-output\supabase_rls_apply_plan.json",
        help="Caminho do JSON de saida",
    )
    parser.add_argument("--schema", default="public", help="Schema alvo (padrao: public)")
    parser.add_argument("--enable-rls", action="store_true", default=True, help="Inclui ENABLE ROW LEVEL SECURITY")
    parser.add_argument(
        "--with-policy-templates",
        action="store_true",
        help="Inclui templates de CREATE POLICY para tabelas sem policy",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Executa mutacoes no banco (sem esta flag, roda apenas em dry_run)",
    )
    args = parser.parse_args()

    audit_path = Path(args.audit_json)
    if not audit_path.exists():
        raise SystemExit(f"ERRO: Arquivo de auditoria nao encontrado: {audit_path}")

    audit_data = json.loads(audit_path.read_text(encoding="utf-8-sig"))
    plan = build_plan(audit_data, args.schema, args.enable_rls, args.with_policy_templates)

    dry_run = not args.apply
    executed = []
    errors = []

    if not dry_run:
        load_env_file()
        db_url = os.getenv("DATABASE_URL") or os.getenv("SUPABASE_DB_URL")
        if not db_url:
            raise SystemExit("ERRO: DATABASE_URL nao encontrada para aplicar mutacoes.")
        conn_str = sanitize_db_url(db_url)
        with psycopg.connect(conn_str) as conn:
            for item in plan:
                if item["action"] != "enable_rls":
                    continue
                try:
                    with conn.cursor() as cur:
                        cur.execute(item["sql"])
                    conn.commit()
                    executed.append({"table": item["table"], "sql": item["sql"], "status": "applied"})
                except Exception as exc:
                    conn.rollback()
                    errors.append({"table": item["table"], "sql": item["sql"], "error": str(exc)})

    payload = {
        "tool": "apply_supabase_rls",
        "status": "success" if not errors else "partial_error",
        "dry_run": dry_run,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "schema": args.schema,
        "summary": {
            "planned_actions": len(plan),
            "enable_rls_count": sum(1 for p in plan if p["action"] == "enable_rls"),
            "policy_templates_count": sum(1 for p in plan if p["action"] == "create_policy_template"),
            "executed_count": len(executed),
            "errors_count": len(errors),
        },
        "plan": plan,
        "executed": executed,
        "errors": errors,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    mode_label = "DRY-RUN" if dry_run else "APPLIED"
    print(f"[{mode_label}] JSON salvo em: {out_path} | Acoes planejadas: {len(plan)} | Executadas: {len(executed)}")


if __name__ == "__main__":
    main()