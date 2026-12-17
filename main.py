"""Punto de entrada CLI del Auditor de Seguridad AWS IAM & Terraform (CIS AWS v3.0)."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.charts import generate_all_charts
from src.html_report import write_html_report
from src.iam_auditor import MODULE_NAME as IAM_MODULE, audit_iam_directory
from src.models import AssetScore, Finding, SEVERITY_ORDER, score_to_grade
from src.terraform_auditor import MODULE_NAME as TF_MODULE, audit_terraform_directory

BASE_DIR = Path(__file__).resolve().parent


def _display_path(path: Path) -> str:
    """Formatea una ruta relativa al repositorio cuando es posible para reportes portables."""
    try:
        return path.resolve().relative_to(BASE_DIR).as_posix()
    except ValueError:
        return path.as_posix()


def run_audit(iam_dir: Path, tf_dir: Path) -> dict[str, Any]:
    """Ejecuta ambos módulos (IAM + Terraform) y consolida métricas CIS AWS v3.0."""
    iam_findings, iam_assets = audit_iam_directory(iam_dir)
    tf_findings, tf_assets = audit_terraform_directory(tf_dir)

    all_findings: list[Finding] = [*iam_findings, *tf_findings]
    all_assets: list[AssetScore] = [*iam_assets, *tf_assets]

    module_scores: dict[str, int] = {}
    if iam_assets:
        module_scores[IAM_MODULE] = round(sum(a.score for a in iam_assets) / len(iam_assets))
    if tf_assets:
        module_scores[TF_MODULE] = round(sum(a.score for a in tf_assets) / len(tf_assets))

    if all_assets:
        global_score = round(sum(a.score for a in all_assets) / len(all_assets))
    else:
        global_score = 100

    global_grade = score_to_grade(global_score)
    sev_counts = Counter(f.severity.upper() for f in all_findings)
    cis_counts = Counter(f.cis_control for f in all_findings)
    section_counts = Counter(f.cis_section for f in all_findings)
    critical_count = sev_counts.get("CRITICAL", 0)

    return {
        "benchmark": "CIS AWS Foundations Benchmark v3.0",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "iam_dir": _display_path(iam_dir),
        "tf_dir": _display_path(tf_dir),
        "global_score": global_score,
        "global_grade": global_grade,
        "module_scores": module_scores,
        "asset_scores": all_assets,
        "summary": {
            "assets_audited": len(all_assets),
            "vulnerable_assets": sum(1 for a in all_assets if a.findings_count > 0),
            "hardened_assets": sum(1 for a in all_assets if a.findings_count == 0),
            "total_findings": len(all_findings),
            "severity_counts": {sev: sev_counts.get(sev, 0) for sev in SEVERITY_ORDER if sev != "INFO"},
            "cis_control_counts": dict(cis_counts.most_common()),
            "cis_section_counts": dict(section_counts.most_common()),
            "ci_gate_passed": critical_count == 0,
        },
        "findings": all_findings,
    }


def write_json_summary(audit_report: dict[str, Any], output_path: Path) -> Path:
    """Exporta el resumen estructurado de auditoría en formato JSON."""
    payload = {
        "benchmark": audit_report["benchmark"],
        "generated_at": audit_report["generated_at"],
        "iam_dir": audit_report["iam_dir"],
        "tf_dir": audit_report["tf_dir"],
        "global_score": audit_report["global_score"],
        "global_grade": audit_report["global_grade"],
        "module_scores": audit_report["module_scores"],
        "summary": audit_report["summary"],
        "asset_scores": [asset.to_dict() for asset in audit_report["asset_scores"]],
        "findings": [finding.to_dict() for finding in audit_report["findings"]],
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return output_path


def _build_parser() -> argparse.ArgumentParser:
    """Configura los argumentos CLI del auditor."""
    parser = argparse.ArgumentParser(
        description=(
            "Auditor offline de seguridad AWS IAM (JSON) y Terraform (.tf) "
            "mapeado a CIS AWS Foundations Benchmark v3.0."
        )
    )
    parser.add_argument(
        "--iam-dir",
        type=Path,
        default=BASE_DIR / "samples" / "iam_policies",
        help="Directorio con políticas AWS IAM en formato JSON.",
    )
    parser.add_argument(
        "--tf-dir",
        type=Path,
        default=BASE_DIR / "samples" / "terraform",
        help="Directorio con archivos de infraestructura Terraform (.tf).",
    )
    parser.add_argument(
        "--output-html",
        type=Path,
        default=BASE_DIR / "output" / "reporte_aws_cis.html",
        help="Ruta de salida para el reporte HTML en modo oscuro.",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=BASE_DIR / "reports" / "resumen_aws_cis.json",
        help="Ruta de salida para el resumen estructurado JSON.",
    )
    parser.add_argument(
        "--charts-dir",
        type=Path,
        default=BASE_DIR / "docs" / "img",
        help="Directorio donde se guardan los 3 gráficos PNG.",
    )
    parser.add_argument(
        "--no-charts",
        action="store_true",
        help="Omite la generación de gráficos PNG (útil para validaciones rápidas en CI).",
    )
    parser.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Devuelve código de salida 1 si existe al menos 1 hallazgo CRITICAL (CI Gate).",
    )
    return parser


def _print_console_summary(audit_report: dict[str, Any]) -> None:
    """Muestra un resumen ejecutivo legible en consola."""
    summary = audit_report["summary"]
    sev = summary["severity_counts"]
    print("=" * 72)
    print(" AUDITOR DE SEGURIDAD AWS IAM & TERRAFORM — CIS AWS BENCHMARK v3.0")
    print("=" * 72)
    print(
        f" Postura Global : {audit_report['global_score']}/100 "
        f"(Nota {audit_report['global_grade']})"
    )
    print(
        f" Activos        : {summary['assets_audited']} "
        f"({summary['vulnerable_assets']} con hallazgos, {summary['hardened_assets']} hardened)"
    )
    print(
        f" Hallazgos      : {summary['total_findings']} "
        f"[CRITICAL={sev['CRITICAL']}, HIGH={sev['HIGH']}, "
        f"MEDIUM={sev['MEDIUM']}, LOW={sev['LOW']}]"
    )
    print("-" * 72)
    for asset in audit_report["asset_scores"]:
        print(
            f"  - {asset.asset:<34} | {asset.score:>3}/100 ({asset.grade}) | "
            f"{asset.findings_count} hallazgos ({asset.critical_count} CRITICAL)"
        )
    print("=" * 72)


def main(argv: list[str] | None = None) -> int:
    """Ejecuta la auditoría completa, exporta reportes y aplica el CI Gate."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    audit_report = run_audit(args.iam_dir, args.tf_dir)
    write_json_summary(audit_report, args.output_json)
    write_html_report(audit_report, args.output_html)

    if not args.no_charts:
        generate_all_charts(
            audit_report["findings"],
            audit_report["asset_scores"],
            args.charts_dir,
        )

    _print_console_summary(audit_report)

    critical_count = audit_report["summary"]["severity_counts"]["CRITICAL"]
    if args.fail_on_critical and critical_count > 0:
        print(f"[CI GATE] BLOQUEADO: se detectaron {critical_count} hallazgos CRITICAL.")
        return 1

    print("[CI GATE] APROBADO." if critical_count == 0 else "[INFO] Auditoría completada.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
