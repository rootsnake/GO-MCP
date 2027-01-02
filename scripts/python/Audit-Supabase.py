#!/usr/bin/env python3
"""Auditoria somente de leitura da estrutura e permissões PostgreSQL/Supabase.

Por omissão analisa o schema public. Use --all-schemas para analisar os schemas
não internos. Não lê dados das tabelas nem altera a base de dados.
Requer psycopg 3: pip install "psycopg[binary]"
"""
import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import psycopg

UNSUPPORTED_PSYCOPG_PARAMS = {"pgbouncer", "connection_limit", "pool_timeout"}
SYSTEM_SCHEMAS = ("pg_catalog", "information_schema", "pg_toast")


def load_env_file() -> None:
    candidates = [
        Path(__file__).resolve().parent / "config.env",
        Path(__file__).resolve().parent / ".env",
        Path(__file__).resolve().parent.parent / "config.env",
        Path(r"C:\AUTOM\config.env"), Path(r"C:\AUTOM\.env"),
    ]
    for env_path in candidates:
        if env_path.exists():
            for raw_line in env_path.read_text(encoding="utf-8-sig").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))
            break


def sanitize_db_url(db_url: str) -> str:
    parsed = urlparse(db_url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    for param in UNSUPPORTED_PSYCOPG_PARAMS:
        query.pop(param, None)
    if ("supabase.co" in parsed.netloc or "pooler.supabase.com" in parsed.netloc) and "sslmode" not in query:
        query["sslmode"] = "require"
    return urlunparse(parsed._replace(query=urlencode(query)))


def fetch_all(cur, sql, params=()):
    cur.execute(sql, params)
    names = [d.name for d in cur.description]
    return [dict(zip(names, row)) for row in cur.fetchall()]


def main() -> None:
    parser = argparse.ArgumentParser(description="Auditoria read-only de estrutura, grants e RLS do Supabase.")
    parser.add_argument(
        "--out",
        default=r"C:\AUTOM\test-output\supabase_database_audit.json",
        help="Ficheiro JSON de saída (predefinição: C:\\AUTOM\\test-output\\supabase_database_audit.json)",
    )
    parser.add_argument("--schema", default="public", help="Schema alvo (predefinição: public)")
    parser.add_argument("--all-schemas", action="store_true", help="Inclui todos os schemas não internos")
    args = parser.parse_args()

    load_env_file()
    db_url = os.getenv("DATABASE_URL") or os.getenv("SUPABASE_DB_URL")
    if not db_url:
        raise SystemExit("ERRO: defina DATABASE_URL ou SUPABASE_DB_URL no ambiente/config.env.")

    with psycopg.connect(sanitize_db_url(db_url), connect_timeout=15) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT current_database(), current_user, version(), current_setting('server_version')")
            db_name, db_user, pg_version, server_version = cur.fetchone()
            cur.execute("SELECT rolname FROM pg_roles WHERE rolname IN ('anon','authenticated','service_role','authenticator') ORDER BY rolname")
            known_roles = {row[0] for row in cur.fetchall()}

            schema_filter = "n.nspname NOT LIKE 'pg\\_%%' AND n.nspname <> 'information_schema'" if args.all_schemas else "n.nspname = %s"
            schema_params = () if args.all_schemas else (args.schema,)
            objects = fetch_all(cur, f"""
                SELECT n.nspname AS schema_name, c.relname AS object_name,
                       CASE c.relkind WHEN 'r' THEN 'table' WHEN 'p' THEN 'partitioned_table'
                         WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized_view'
                         WHEN 'f' THEN 'foreign_table' ELSE c.relkind::text END AS object_type,
                       pg_get_userbyid(c.relowner) AS owner,
                       c.relrowsecurity AS rls_enabled, c.relforcerowsecurity AS rls_forced,
                       c.reltuples::bigint AS estimated_rows,
                       obj_description(c.oid, 'pg_class') AS comment
                FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE {schema_filter} AND c.relkind IN ('r','p','v','m','f')
                ORDER BY n.nspname,c.relname
            """, schema_params)
            object_keys = [(o['schema_name'], o['object_name']) for o in objects]

            columns = fetch_all(cur, f"""
                SELECT n.nspname AS schema_name, c.relname AS object_name,
                       a.attnum AS ordinal_position, a.attname AS column_name,
                       format_type(a.atttypid,a.atttypmod) AS data_type,
                       NOT a.attnotnull AS is_nullable,
                       pg_get_expr(ad.adbin,ad.adrelid) AS default_expression,
                       col_description(c.oid,a.attnum) AS comment,
                       a.attidentity AS identity_kind, a.attgenerated AS generated_kind
                FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
                JOIN pg_namespace n ON n.oid=c.relnamespace
                LEFT JOIN pg_attrdef ad ON ad.adrelid=c.oid AND ad.adnum=a.attnum
                WHERE {schema_filter} AND c.relkind IN ('r','p','v','m','f')
                  AND a.attnum>0 AND NOT a.attisdropped
                ORDER BY n.nspname,c.relname,a.attnum
            """, schema_params)

            constraints = fetch_all(cur, f"""
                SELECT n.nspname AS schema_name, c.relname AS object_name, con.conname AS constraint_name,
                       CASE con.contype WHEN 'p' THEN 'PRIMARY KEY' WHEN 'f' THEN 'FOREIGN KEY'
                         WHEN 'u' THEN 'UNIQUE' WHEN 'c' THEN 'CHECK' WHEN 'x' THEN 'EXCLUSION' ELSE con.contype::text END AS type,
                       pg_get_constraintdef(con.oid,true) AS definition,
                       rn.nspname AS referenced_schema, rc.relname AS referenced_table
                FROM pg_constraint con JOIN pg_class c ON c.oid=con.conrelid
                JOIN pg_namespace n ON n.oid=c.relnamespace
                LEFT JOIN pg_class rc ON rc.oid=con.confrelid LEFT JOIN pg_namespace rn ON rn.oid=rc.relnamespace
                WHERE {schema_filter} ORDER BY n.nspname,c.relname,con.conname
            """, schema_params)

            indexes = fetch_all(cur, f"""
                SELECT n.nspname AS schema_name, t.relname AS object_name, i.relname AS index_name,
                       ix.indisprimary AS is_primary, ix.indisunique AS is_unique,
                       ix.indisvalid AS is_valid, pg_get_indexdef(i.oid) AS definition
                FROM pg_index ix JOIN pg_class t ON t.oid=ix.indrelid JOIN pg_class i ON i.oid=ix.indexrelid
                JOIN pg_namespace n ON n.oid=t.relnamespace
                WHERE {schema_filter} ORDER BY n.nspname,t.relname,i.relname
            """, schema_params)

            policies = fetch_all(cur, f"""
                SELECT n.nspname AS schema_name,c.relname AS object_name,p.polname AS policy_name,
                       CASE p.polcmd WHEN 'r' THEN 'SELECT' WHEN 'a' THEN 'INSERT' WHEN 'w' THEN 'UPDATE'
                         WHEN 'd' THEN 'DELETE' WHEN '*' THEN 'ALL' ELSE p.polcmd::text END AS command,
                       CASE WHEN p.polpermissive THEN 'PERMISSIVE' ELSE 'RESTRICTIVE' END AS policy_mode,
                       COALESCE((SELECT json_agg(CASE WHEN x.role_oid=0 THEN 'PUBLIC' ELSE r.rolname END ORDER BY x.ord)
                                 FROM unnest(p.polroles) WITH ORDINALITY x(role_oid,ord)
                                 LEFT JOIN pg_roles r ON r.oid=x.role_oid),'[]'::json) AS target_roles,
                       pg_get_expr(p.polqual,p.polrelid) AS using_expression,
                       pg_get_expr(p.polwithcheck,p.polrelid) AS with_check_expression
                FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE {schema_filter} ORDER BY n.nspname,c.relname,p.polname
            """, schema_params)

            # ACL explícita/por omissão, com privilégios por objecto e privilégios efectivos
            # dos papéis anon/authenticated quando esses papéis existem.
            grants = fetch_all(cur, f"""
                SELECT n.nspname AS schema_name,c.relname AS object_name,
                       CASE c.relkind WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized_view'
                         WHEN 'p' THEN 'partitioned_table' ELSE 'table' END AS object_type,
                       pg_get_userbyid(c.relowner) AS owner,
                       CASE WHEN acl.grantee=0 THEN 'PUBLIC' ELSE gr.rolname END AS grantee,
                       CASE WHEN acl.grantor=0 THEN 'PUBLIC' ELSE go.rolname END AS grantor,
                       acl.privilege_type, acl.is_grantable
                FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl,acldefault('r',c.relowner))) acl
                LEFT JOIN pg_roles gr ON gr.oid=acl.grantee LEFT JOIN pg_roles go ON go.oid=acl.grantor
                WHERE {schema_filter} AND c.relkind IN ('r','p','v','m','f')
                ORDER BY n.nspname,c.relname,grantee,acl.privilege_type
            """, schema_params)

            effective = []
            for schema_name, object_name in object_keys:
                item = {"schema_name": schema_name, "object_name": object_name, "roles": {}}
                for role in ("anon", "authenticated"):
                    if role not in known_roles:
                        continue
                    cur.execute("""SELECT has_table_privilege(%s, %s, 'SELECT'),
                                          has_table_privilege(%s, %s, 'INSERT'),
                                          has_table_privilege(%s, %s, 'UPDATE'),
                                          has_table_privilege(%s, %s, 'DELETE'),
                                          has_table_privilege(%s, %s, 'TRUNCATE'),
                                          has_table_privilege(%s, %s, 'REFERENCES'),
                                          has_table_privilege(%s, %s, 'TRIGGER')""",
                                (role, f'"{schema_name}"."{object_name}"', role, f'"{schema_name}"."{object_name}"',
                                 role, f'"{schema_name}"."{object_name}"', role, f'"{schema_name}"."{object_name}"',
                                 role, f'"{schema_name}"."{object_name}"', role, f'"{schema_name}"."{object_name}"',
                                 role, f'"{schema_name}"."{object_name}"'))
                    vals = cur.fetchone()
                    item["roles"][role] = dict(zip(("select","insert","update","delete","truncate","references","trigger"), vals))
                effective.append(item)

            schemas = fetch_all(cur, """
                SELECT n.nspname AS schema_name, pg_get_userbyid(n.nspowner) AS owner,
                       has_schema_privilege('anon',n.oid,'USAGE') AS anon_usage,
                       has_schema_privilege('anon',n.oid,'CREATE') AS anon_create,
                       has_schema_privilege('authenticated',n.oid,'USAGE') AS authenticated_usage,
                       has_schema_privilege('authenticated',n.oid,'CREATE') AS authenticated_create
                FROM pg_namespace n WHERE n.nspname NOT LIKE 'pg\\_%%' AND n.nspname <> 'information_schema'
                ORDER BY n.nspname
            """) if {'anon','authenticated'}.issubset(known_roles) else []

            routines = fetch_all(cur, f"""
                SELECT n.nspname AS schema_name,p.proname AS routine_name,
                       pg_get_function_identity_arguments(p.oid) AS arguments,
                       CASE p.prokind WHEN 'p' THEN 'procedure' WHEN 'a' THEN 'aggregate' ELSE 'function' END AS routine_type,
                       pg_get_userbyid(p.proowner) AS owner, p.prosecdef AS security_definer,
                       p.provolatile AS volatility, p.proconfig AS settings,
                       has_function_privilege('anon',p.oid,'EXECUTE') AS anon_execute,
                       has_function_privilege('authenticated',p.oid,'EXECUTE') AS authenticated_execute,
                       pg_get_function_result(p.oid) AS return_type
                FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                WHERE {schema_filter} AND p.prokind IN ('f','p')
                ORDER BY n.nspname,p.proname
            """, schema_params) if {'anon','authenticated'}.issubset(known_roles) else []

    # Relaciona os detalhes a cada objecto para facilitar leitura e consumo por ferramentas.
    by_key = {(o['schema_name'], o['object_name']): o for o in objects}
    for section, key in ((columns, 'columns'), (constraints, 'constraints'), (indexes, 'indexes'), (policies, 'policies')):
        for row in section:
            parent = by_key.get((row['schema_name'], row['object_name']))
            if parent is not None:
                parent.setdefault(key, []).append(row)
    grant_map = {}
    for row in grants:
        grant_map.setdefault((row['schema_name'],row['object_name']),[]).append(row)
    effective_map = {(x['schema_name'],x['object_name']):x['roles'] for x in effective}
    findings = []
    for obj in objects:
        key = (obj['schema_name'],obj['object_name'])
        obj['grants'] = grant_map.get(key, [])
        obj['effective_privileges'] = effective_map.get(key, {})
        if obj['object_type'] in ('table','partitioned_table'):
            if not obj['rls_enabled']:
                findings.append({"severity":"HIGH","object":f"{key[0]}.{key[1]}","finding":"RLS desactivado"})
            if obj['effective_privileges'].get('anon',{}).get('select') and not obj['rls_enabled']:
                findings.append({"severity":"HIGH","object":f"{key[0]}.{key[1]}","finding":"anon tem SELECT e RLS está desactivado"})
            if obj['effective_privileges'].get('anon',{}).get('insert') or obj['effective_privileges'].get('anon',{}).get('update') or obj['effective_privileges'].get('anon',{}).get('delete'):
                findings.append({"severity":"REVIEW","object":f"{key[0]}.{key[1]}","finding":"anon tem privilégio de escrita; validar se é intencional"})
            anon_policies = [p for p in obj.get('policies',[]) if 'anon' in p['target_roles'] or 'PUBLIC' in p['target_roles']]
            if obj['rls_enabled'] and not anon_policies:
                findings.append({"severity":"INFO","object":f"{key[0]}.{key[1]}","finding":"Sem política RLS dirigida a anon/PUBLIC; acesso anon pode estar bloqueado"})
    payload = {
        "tool":"supabase_database_audit", "status":"success",
        "timestamp":datetime.now(timezone.utc).isoformat(),
        "connection":{"database":db_name,"connected_as":db_user,"server_version":server_version,"postgres_version":pg_version.splitlines()[0]},
        "scope":{"all_non_system_schemas":args.all_schemas,"requested_schema":None if args.all_schemas else args.schema},
        "roles_found":sorted(known_roles),
        "summary":{"objects":len(objects),"tables_and_partitions":sum(o['object_type'] in ('table','partitioned_table') for o in objects),
                   "views":sum(o['object_type']=='view' for o in objects),"rls_disabled_tables":[f"{o['schema_name']}.{o['object_name']}" for o in objects if o['object_type'] in ('table','partitioned_table') and not o['rls_enabled']],
                   "anon_write_access":[f"{o['schema_name']}.{o['object_name']}" for o in objects if any(o.get('effective_privileges',{}).get('anon',{}).get(x) for x in ('insert','update','delete','truncate'))],
                   "findings_by_severity":{s:sum(f['severity']==s for f in findings) for s in ('HIGH','REVIEW','INFO')}},
        "schemas":schemas,"objects":objects,"routines":routines,"findings":findings,
        "limitations":["A auditoria é de metadados; não lê nem classifica o conteúdo das linhas.",
                       "A presença de uma política não prova que a regra de negócio está correcta.",
                       "Views e funções SECURITY DEFINER exigem revisão manual da definição e do caminho de execução.",
                       "O resultado reflecte os privilégios do servidor no momento da execução; validar também via API/PostgREST como anon."],
    }
    out_path=Path(args.out)
    out_path.parent.mkdir(parents=True,exist_ok=True)
    out_path.write_text(json.dumps(payload,indent=2,ensure_ascii=False,default=str),encoding='utf-8')
    print(f"JSON salvo em: {out_path}")
    print(f"Objectos: {len(objects)} | Findings: {len(findings)} | RLS desactivado: {len(payload['summary']['rls_disabled_tables'])}")
    print("A auditoria não leu dados das tabelas nem alterou a base de dados.")


if __name__ == '__main__':
    main()
