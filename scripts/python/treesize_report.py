import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path


def human_size_gb(size_bytes: int) -> float:
    return round(size_bytes / (1024 ** 3), 2)


def human_size_mb(size_bytes: int) -> float:
    return round(size_bytes / (1024 ** 2), 2)


def main():
    parser = argparse.ArgumentParser(
        description="Le o JSON de todos os discos e exibe inteligencia estilo TreeSize Free."
    )
    parser.add_argument(
        "--audit",
        default=r"C:\AUTOM\test-output\all_drives_audit.json",
        help="Caminho do JSON gerado pelo disk_audit.ps1",
    )
    parser.add_argument(
        "--drive",
        default="C:",
        help="Drive para detalhar extensoes/arquivos/subpastas (ex: C:)",
    )
    parser.add_argument(
        "--ext",
        default=".mp4",
        help="Extensao alvo para raio-x de candidatos (ex: .mp4, .jpg, .zip)",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Quantidade de itens exibidos por ranking",
    )
    parser.add_argument(
        "--save-summary",
        default=r"C:\AUTOM\test-output\treesize_summary.json",
        help="Salva resumo JSON enxuto em test-output",
    )
    args = parser.parse_args()

    target_drive = args.drive.upper() if args.drive.endswith(":") else f"{args.drive.upper()}:"
    target_ext = args.ext.lower() if args.ext.startswith(".") else f".{args.ext.lower()}"

    audit_path = Path(args.audit)
    if not audit_path.exists():
        raise SystemExit(f"Arquivo de auditoria nao encontrado: {audit_path}")

    with audit_path.open("r", encoding="utf-8-sig") as f:
        data = json.load(f)

    drives = data.get("Drives", [])
    drives_map = {d["Drive"].upper(): d for d in drives}

    print("=" * 72)
    print(f"TREESIZE AUDIT | HOST: {data.get('Hostname')} | TIMESTAMP: {data.get('Timestamp')}")
    print("=" * 72)

    print("\n[1] RESUMO DE TODOS OS VOLUMES")
    volumes_summary = []
    for d in drives:
        s = d["Summary"]
        alert = " [ALERTA < LIMITE]" if d.get("AlertTriggered") else ""
        used_pct = round(100.0 - float(s["FreePercent"]), 2)
        print(
            f"  {d['Drive']}  Usado: {s['UsedGB']:7.2f} GB ({used_pct:5.2f}%) | "
            f"Livre: {s['FreeGB']:7.2f} GB ({s['FreePercent']:5.2f}%) | "
            f"Total: {s['SizeGB']:7.2f} GB{alert}"
        )
        volumes_summary.append({
            "drive": d["Drive"],
            "used_gb": s["UsedGB"],
            "used_percent": used_pct,
            "free_gb": s["FreeGB"],
            "free_percent": s["FreePercent"],
            "size_gb": s["SizeGB"],
            "alert": d.get("AlertTriggered", False),
        })

    if target_drive not in drives_map:
        raise SystemExit(f"\nDrive {target_drive} nao encontrado no JSON.")

    d_info = drives_map[target_drive]
    used_total_gb = max(float(d_info["Summary"]["UsedGB"]), 0.01)

    print(f"\n[2] TOP {args.top} PASTAS PESADAS EM {target_drive}")
    heavy_folders = d_info.get("HeavyFolders", [])[: args.top]
    for idx, hf in enumerate(heavy_folders, 1):
        pct_of_used = round((float(hf["SizeGB"]) / used_total_gb) * 100, 2)
        print(f"  {idx:2d}. {hf['Folder']:<45} {hf['SizeGB']:7.2f} GB  ({pct_of_used:5.2f}% do usado)")

    print(f"\n[3] TOP {args.top} EXTENSOES POR VOLUME EM {target_drive}")
    by_ext = d_info.get("ByExtension", [])[: args.top]
    for idx, ext_item in enumerate(by_ext, 1):
        print(
            f"  {idx:2d}. {ext_item['Extension']:<16} {ext_item['TotalGB']:7.2f} GB  "
            f"({ext_item['FileCount']} arquivos)"
        )

    print(f"\n[4] TOP {args.top} MAIORES ARQUIVOS EM {target_drive}")
    largest_files = d_info.get("LargestFiles", [])[: args.top]
    for idx, lf in enumerate(largest_files, 1):
        print(f"  {idx:2d}. {lf['SizeGB']:7.3f} GB | {lf['Name']} -> {lf['FullPath']}")

    # Inteligência específica da extensão alvo (ex.: .mp4)
    indexed = [
        item for item in d_info.get("IndexedFiles", [])
        if item["Extension"].lower() == target_ext
    ]
    total_ext_bytes = sum(int(x["SizeBytes"]) for x in indexed)
    locked = [x for x in indexed if x.get("IsLocked")]
    readonly_files = [x for x in indexed if x.get("IsReadOnly")]
    name_counts = Counter(x["Name"].lower() for x in indexed)
    dup_names = {k: v for k, v in name_counts.items() if v > 1}

    by_subdir = defaultdict(lambda: {"count": 0, "bytes": 0})
    for x in indexed:
        sub = x.get("RelativeDir") or "(raiz)"
        by_subdir[sub]["count"] += 1
        by_subdir[sub]["bytes"] += int(x["SizeBytes"])

    top_subdirs = [
        {
            "subdir": sub,
            "file_count": info["count"],
            "total_gb": human_size_gb(info["bytes"]),
            "total_mb": human_size_mb(info["bytes"]),
        }
        for sub, info in sorted(by_subdir.items(), key=lambda kv: kv[1]["bytes"], reverse=True)[: args.top]
    ]

    print(f"\n[5] INTELIGENCIA PARA EXTENSAO '{target_ext}' EM {target_drive} (SEM MOVER NADA)")
    print(f"  Arquivos encontrados: {len(indexed)}")
    print(f"  Espaco total:         {human_size_gb(total_ext_bytes):.2f} GB ({human_size_mb(total_ext_bytes):.2f} MB)")
    print(f"  Bloqueados/em uso:    {len(locked)}")
    print(f"  Somente leitura:      {len(readonly_files)}")
    print(f"  Nomes duplicados:     {len(dup_names)} nomes aparecem mais de 1x")

    if top_subdirs:
        print(f"\n  Subpastas de origem com mais '{target_ext}':")
        for s in top_subdirs:
            print(f"    - {s['subdir']:<42} {s['total_gb']:7.2f} GB ({s['file_count']} arq)")

    if locked:
        print("\n  Arquivos em uso/bloqueados agora:")
        for lf in locked[: args.top]:
            print(f"    - {lf['FullPath']} ({lf['SizeMB']} MB)")

    summary_payload = {
        "source_audit": str(audit_path),
        "hostname": data.get("Hostname"),
        "target_drive": target_drive,
        "target_extension": target_ext,
        "volumes": volumes_summary,
        "heavy_folders": heavy_folders,
        "by_extension": by_ext,
        "largest_files": largest_files,
        "extension_intelligence": {
            "extension": target_ext,
            "file_count": len(indexed),
            "total_gb": human_size_gb(total_ext_bytes),
            "total_mb": human_size_mb(total_ext_bytes),
            "locked_count": len(locked),
            "readonly_count": len(readonly_files),
            "duplicate_name_groups": len(dup_names),
            "top_source_subdirs": top_subdirs,
            "locked_files": locked,
        },
    }

    if args.save_summary:
        out_path = Path(args.save_summary)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary_payload, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nResumo JSON salvo em: {out_path}")


if __name__ == "__main__":
    main()