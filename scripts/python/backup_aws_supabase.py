import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import psycopg
from psycopg.types.json import Jsonb

UNSUPPORTED_PSYCOPG_PARAMS = {"pgbouncer", "connection_limit", "pool_timeout"}


def load_env_file() -> None:
    candidates = [
        Path(__file__).resolve().parent / "config.env",
        Path(__file__).resolve().parent / ".env",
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


def quote_ident(ident: str) -> str:
    return '"' + ident.replace('"', '""') + '"'


def resolve_table_name(conn: psycopg.Connection, schema: str, preferred: str) -> str:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT table_name
            FROM information_schema.tables
            WHERE table_schema = %s AND table_type = 'BASE TABLE'
            """,
            (schema,),
        )
        available = [r[0] for r in cur.fetchall()]

    if preferred in available:
        return preferred

    for fallback in ("questoes", "aws_questions", "questions"):
        if fallback in available:
            return fallback

    raise SystemExit(
        f"ERRO: Tabela '{preferred}' nao encontrada no schema '{schema}'. "
        f"Tabelas disponiveis: {', '.join(sorted(available))}"
    )


def validate_questions(rows: list[dict]) -> list[str]:
    errors = []
    seen_ids = set()
    for idx, item in enumerate(rows):
        qid = str(item.get("id") or "").strip()
        category = str(item.get("category") or "").strip()
        question = str(item.get("question") or "").strip()
        options = item.get("options")
        answer_index = item.get("answer_index")
        explanation = str(item.get("explanation") or "").strip()

        if not qid:
            errors.append(f"Item {idx}: 'id' vazio ou ausente.")
        elif qid in seen_ids:
            errors.append(f"Item {idx}: 'id' duplicado no arquivo ('{qid}').")
        seen_ids.add(qid)

        if not category:
            errors.append(f"Item {idx} ({qid}): 'category' vazio ou ausente.")
        if not question:
            errors.append(f"Item {idx} ({qid}): 'question' vazio ou ausente.")
        if not isinstance(options, list) or len(options) < 2:
            errors.append(f"Item {idx} ({qid}): 'options' deve ser uma lista com pelo menos 2 opcoes.")
        if not isinstance(answer_index, int) or isinstance(answer_index, bool):
            errors.append(f"Item {idx} ({qid}): 'answer_index' deve ser inteiro.")
        elif isinstance(options, list) and not (0 <= answer_index < len(options)):
            errors.append(f"Item {idx} ({qid}): 'answer_index' ({answer_index}) fora do limite de 'options'.")
        if not explanation:
            errors.append(f"Item {idx} ({qid}): 'explanation' vazio ou ausente.")
    return errors


def export_backup(conn: psycopg.Connection, schema: str, table: str, out_path: Path) -> int:
    q_table = f"{quote_ident(schema)}.{quote_ident(table)}"
    with conn.cursor() as cur:
        cur.execute(
            f"SELECT id, category, question, options, answer_index, explanation "
            f"FROM {q_table} ORDER BY id"
        )
        cols = [d[0] for d in cur.description]
        records = [dict(zip(cols, row)) for row in cur.fetchall()]

    payload = {
        "tool": "backup_aws_supabase",
        "schema": schema,
        "table": table,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "total": len(records),
        "questions": records,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return len(records)


def restore_from_json(
    conn: psycopg.Connection,
    schema: str,
    table: str,
    src_path: Path,
    upsert: bool,
    apply: bool,
) -> tuple[int, int]:
    if not src_path.exists():
        raise SystemExit(f"ERRO: Arquivo nao encontrado: {src_path}")

    raw_data = json.loads(src_path.read_text(encoding="utf-8-sig"))
    rows = raw_data.get("questions") if isinstance(raw_data, dict) else raw_data
    if not isinstance(rows, list):
        raise SystemExit("ERRO: JSON deve ser uma lista ou um objeto contendo 'questions'.")

    errors = validate_questions(rows)
    if errors:
        print("ERROS DE VALIDACAO ENCONTRADOS:")
        for err in errors[:30]:
            print(" -", err)
        raise SystemExit(f"Abortado: {len(errors)} erro(s) encontrado(s).")

    q_table = f"{quote_ident(schema)}.{quote_ident(table)}"
    conflict_sql = (
        "ON CONFLICT (id) DO UPDATE SET "
        "category = EXCLUDED.category, "
        "question = EXCLUDED.question, "
        "options = EXCLUDED.options, "
        "answer_index = EXCLUDED.answer_index, "
        "explanation = EXCLUDED.explanation"
        if upsert
        else "ON CONFLICT (id) DO NOTHING"
    )
    insert_sql = (
        f"INSERT INTO {q_table} (id, category, question, options, answer_index, explanation) "
        f"VALUES (%s, %s, %s, %s, %s, %s) {conflict_sql}"
    )

    if not apply:
        print(f"[DRY-RUN] Arquivo valido com {len(rows)} questao(oes). Use --apply para gravar no banco.")
        return len(rows), 0

    affected = 0
    with conn.cursor() as cur:
        for item in rows:
            cur.execute(
                insert_sql,
                (
                    str(item["id"]).strip(),
                    str(item["category"]).strip(),
                    str(item["question"]).strip(),
                    Jsonb(item["options"]),
                    int(item["answer_index"]),
                    str(item["explanation"]).strip(),
                ),
            )
            affected += cur.rowcount
    conn.commit()
    return len(rows), affected


def main() -> None:
    parser = argparse.ArgumentParser(description="Backup e restauracao/carga de questoes AWS no Supabase.")
    parser.add_argument("--table", default="questoes", help="Nome da tabela de questoes (padrao: questoes)")
    parser.add_argument("--schema", default="public", help="Schema do banco (padrao: public)")
    parser.add_argument(
        "--out",
        default=r"C:\AUTOM\test-output\backup_aws_questions.json",
        help="Caminho do arquivo JSON de backup",
    )
    parser.add_argument(
        "--restore-json",
        help="Caminho do JSON de backup ou novo lote de questoes para importar/restaurar",
    )
    parser.add_argument(
        "--upsert",
        action="store_true",
        help="Atualiza registros existentes com mesmo 'id' (padrao: ignora duplicados)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Aplica alteracoes no banco ao usar --restore-json (sem isso, roda em dry-run)",
    )
    args = parser.parse_args()

    load_env_file()
    db_url = os.getenv("DATABASE_URL") or os.getenv("SUPABASE_DB_URL")
    if not db_url:
        raise SystemExit("ERRO: DATABASE_URL nao encontrada no ambiente ou config.env.")

    conn_str = sanitize_db_url(db_url)
    with psycopg.connect(conn_str) as conn:
        target_table = resolve_table_name(conn, args.schema, args.table)
        if not args.restore_json:
            total = export_backup(conn, args.schema, target_table, Path(args.out))
            print(f"[BACKUP OK] Tabela: {target_table} | Salvo em: {args.out} | Questoes: {total}")
        else:
            valid_count, affected = restore_from_json(
                conn,
                args.schema,
                target_table,
                Path(args.restore_json),
                upsert=args.upsert,
                apply=args.apply,
            )
            mode = "APLICADO" if args.apply else "DRY-RUN"
            print(f"[{mode}] Tabela: {target_table} | Validadas: {valid_count} | Afetadas: {affected}")


if __name__ == "__main__":
    main()