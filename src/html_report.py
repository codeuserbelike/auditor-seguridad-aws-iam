"""Generador de reporte HTML Cloud Security en modo oscuro con escape estricto anti-XSS."""

from __future__ import annotations

import html
from collections import Counter
from pathlib import Path
from typing import Any

from src.models import AssetScore, CIS_CONTROL_LABELS, Finding, SEVERITY_ORDER, score_to_grade


def _esc(value: Any) -> str:
    """Escapa toda cadena dinámica para prevenir XSS en el reporte HTML."""
    return html.escape(str(value), quote=True)


def _severity_badge_class(severity: str) -> str:
    """Mapea severidad a clase CSS permitida."""
    allowed = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
    sev = severity.upper()
    return f"badge-{sev.lower()}" if sev in allowed else "badge-info"


def _score_bar_color(score: int) -> str:
    """Devuelve color seguro para la barra de progreso del puntaje."""
    if score >= 80:
        return "#22c55e"
    if score >= 60:
        return "#eab308"
    if score >= 40:
        return "#f97316"
    return "#ef4444"


def render_html_report(audit_report: dict[str, Any]) -> str:
    """Renderiza el documento HTML completo en modo oscuro para la auditoría CIS AWS."""
    findings: list[Finding] = audit_report["findings"]
    asset_scores: list[AssetScore] = audit_report["asset_scores"]
    module_scores: dict[str, int] = audit_report["module_scores"]
    global_score: int = audit_report["global_score"]
    global_grade: str = audit_report["global_grade"]
    generated_at: str = audit_report["generated_at"]
    iam_dir: str = audit_report["iam_dir"]
    tf_dir: str = audit_report["tf_dir"]

    sev_counts = Counter(f.severity.upper() for f in findings)
    cis_counts = Counter(f.cis_control for f in findings)
    critical_count = sev_counts.get("CRITICAL", 0)
    high_count = sev_counts.get("HIGH", 0)
    medium_count = sev_counts.get("MEDIUM", 0)

    ci_gate_status = (
        f"BLOQUEADO ({critical_count} críticos detectados)"
        if critical_count > 0
        else "APROBADO (0 críticos)"
    )
    ci_gate_class = "gate-fail" if critical_count > 0 else "gate-pass"

    # Tarjetas por módulo
    module_cards: list[str] = []
    for mod_name, mod_score in module_scores.items():
        mod_grade = score_to_grade(mod_score)
        module_cards.append(
            f"""
            <div class="card">
                <div class="card-label">{_esc(mod_name)}</div>
                <div class="card-value" style="color: {_score_bar_color(mod_score)};">{_esc(mod_score)}<span>/100</span></div>
                <div class="card-sub">Calificación: <strong>{_esc(mod_grade)}</strong></div>
            </div>
            """
        )

    # Filas de postura por archivo auditado (Vulnerable vs Hardened)
    asset_rows: list[str] = []
    if asset_scores:
        for asset in sorted(asset_scores, key=lambda a: (a.score, a.asset)):
            bar_color = _score_bar_color(asset.score)
            status_label = "HARDENED" if asset.findings_count == 0 else "CON HALLAZGOS"
            status_cls = "badge-pass" if asset.findings_count == 0 else "badge-critical"
            asset_rows.append(
                f"""
                <tr>
                    <td><code>{_esc(asset.asset)}</code></td>
                    <td>{_esc(asset.module)}</td>
                    <td class="num">{_esc(asset.findings_count)}</td>
                    <td class="num">{_esc(asset.critical_count)}</td>
                    <td>
                        <div class="progress-wrap">
                            <div class="progress-bar" style="width: {max(0, min(100, int(asset.score)))}%; background: {bar_color};"></div>
                        </div>
                    </td>
                    <td class="num"><strong>{_esc(asset.score)}/100 ({_esc(asset.grade)})</strong></td>
                    <td><span class="badge {status_cls}">{_esc(status_label)}</span></td>
                </tr>
                """
            )
    else:
        asset_rows.append(
            "<tr><td colspan='7' class='empty'>No se encontraron activos para auditar.</td></tr>"
        )

    # Tabla resumen de controles CIS AWS v3.0
    cis_rows: list[str] = []
    if cis_counts:
        for ctrl, count in cis_counts.most_common():
            label = CIS_CONTROL_LABELS.get(ctrl, ctrl)
            cis_rows.append(
                f"<tr><td><code>{_esc(ctrl)}</code></td><td>{_esc(label)}</td><td class='num'>{_esc(count)}</td></tr>"
            )
    else:
        cis_rows.append(
            "<tr><td colspan='3' class='empty'>Sin incumplimientos CIS AWS v3.0 detectados.</td></tr>"
        )

    # Tabla detallada de hallazgos ordenados por severidad
    rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
    sorted_findings = sorted(
        findings, key=lambda f: (rank.get(f.severity.upper(), 99), f.cis_control, f.target)
    )
    finding_rows: list[str] = []
    if sorted_findings:
        for finding in sorted_findings:
            badge_cls = _severity_badge_class(finding.severity)
            finding_rows.append(
                f"""
                <tr>
                    <td><span class="badge {badge_cls}">{_esc(finding.severity)}</span></td>
                    <td><code>{_esc(finding.cis_control)}</code></td>
                    <td>{_esc(finding.module)}</td>
                    <td>
                        <div class="finding-title">{_esc(finding.title)}</div>
                        <div class="meta">{_esc(finding.cis_section)}</div>
                    </td>
                    <td><code>{_esc(finding.target)}</code></td>
                    <td><code class="evidence">{_esc(finding.evidence)}</code></td>
                    <td>{_esc(finding.remediation)}</td>
                </tr>
                """
            )
    else:
        finding_rows.append(
            "<tr><td colspan='7' class='empty'>Excelente: 0 hallazgos de seguridad en los activos auditados.</td></tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Reporte Cloud Security — CIS AWS Foundations Benchmark v3.0</title>
  <style>
    :root {{
      --bg: #0f172a;
      --surface: #1e293b;
      --surface-alt: #0b1220;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --critical: #ef4444;
      --high: #f97316;
      --medium: #eab308;
      --low: #38bdf8;
      --pass: #22c55e;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      padding: 28px 20px 48px;
    }}
    .container {{
      max-width: 1260px;
      margin: 0 auto;
    }}
    header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      padding: 24px;
      background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
      border: 1px solid var(--border);
      border-radius: 14px;
      margin-bottom: 24px;
    }}
    h1 {{
      margin: 0 0 6px;
      font-size: 1.65rem;
      letter-spacing: -0.01em;
    }}
    h2 {{
      margin: 28px 0 12px;
      font-size: 1.15rem;
      color: #e2e8f0;
      border-left: 4px solid #38bdf8;
      padding-left: 10px;
    }}
    .subtitle {{
      color: var(--muted);
      font-size: 0.9rem;
    }}
    .gate-pill {{
      padding: 10px 16px;
      border-radius: 999px;
      font-weight: 700;
      font-size: 0.85rem;
      letter-spacing: 0.03em;
      white-space: nowrap;
    }}
    .gate-fail {{
      background: rgba(239, 68, 68, 0.16);
      color: #fca5a5;
      border: 1px solid rgba(239, 68, 68, 0.45);
    }}
    .gate-pass {{
      background: rgba(34, 197, 94, 0.16);
      color: #86efac;
      border: 1px solid rgba(34, 197, 94, 0.45);
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
      gap: 14px;
      margin-bottom: 18px;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px 18px;
    }}
    .card-label {{
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      margin-bottom: 6px;
    }}
    .card-value {{
      font-size: 1.85rem;
      font-weight: 800;
    }}
    .card-value span {{
      font-size: 0.95rem;
      color: var(--muted);
      font-weight: 500;
    }}
    .card-sub {{
      margin-top: 4px;
      font-size: 0.85rem;
      color: var(--muted);
    }}
    .table-wrap {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      overflow-x: auto;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.88rem;
    }}
    th, td {{
      text-align: left;
      padding: 11px 13px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }}
    th {{
      background: var(--surface-alt);
      color: var(--muted);
      font-size: 0.76rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }}
    tr:last-child td {{
      border-bottom: none;
    }}
    .num {{
      text-align: right;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
    }}
    code {{
      background: rgba(15, 23, 42, 0.85);
      border: 1px solid #334155;
      padding: 2px 6px;
      border-radius: 5px;
      font-size: 0.82rem;
      color: #cbd5e1;
      word-break: break-word;
    }}
    .evidence {{
      color: #fde68a;
    }}
    .finding-title {{
      font-weight: 600;
      color: var(--text);
    }}
    .meta {{
      font-size: 0.78rem;
      color: var(--muted);
      margin-top: 3px;
    }}
    .badge {{
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 0.74rem;
      font-weight: 700;
      letter-spacing: 0.04em;
      white-space: nowrap;
    }}
    .badge-critical {{ background: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid #ef4444; }}
    .badge-high {{ background: rgba(249, 115, 22, 0.2); color: #fdba74; border: 1px solid #f97316; }}
    .badge-medium {{ background: rgba(234, 179, 8, 0.2); color: #fde047; border: 1px solid #eab308; }}
    .badge-low {{ background: rgba(56, 189, 248, 0.2); color: #7dd3fc; border: 1px solid #38bdf8; }}
    .badge-info {{ background: rgba(148, 163, 184, 0.2); color: #cbd5e1; border: 1px solid #94a3b8; }}
    .badge-pass {{ background: rgba(34, 197, 94, 0.18); color: #86efac; border: 1px solid #22c55e; }}
    .progress-wrap {{
      width: 140px;
      height: 10px;
      background: var(--surface-alt);
      border-radius: 999px;
      overflow: hidden;
      border: 1px solid var(--border);
      margin-top: 4px;
    }}
    .progress-bar {{
      height: 100%;
      border-radius: 999px;
    }}
    .empty {{
      text-align: center;
      color: var(--pass);
      padding: 20px;
      font-weight: 600;
    }}
    footer {{
      margin-top: 32px;
      text-align: center;
      color: var(--muted);
      font-size: 0.82rem;
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Auditoría Cloud Security — AWS IAM &amp; Terraform (CIS v3.0)</h1>
        <div class="subtitle">
          Análisis 100% offline/defensivo · Generado: {_esc(generated_at)}<br />
          IAM Dir: <code>{_esc(iam_dir)}</code> · Terraform Dir: <code>{_esc(tf_dir)}</code>
        </div>
      </div>
      <div class="gate-pill {ci_gate_class}">CI Gate: {_esc(ci_gate_status)}</div>
    </header>

    <section class="kpi-grid">
      <div class="card">
        <div class="card-label">Postura Global CIS</div>
        <div class="card-value" style="color: {_score_bar_color(global_score)};">{_esc(global_score)}<span>/100</span></div>
        <div class="card-sub">Calificación Global: <strong>{_esc(global_grade)}</strong></div>
      </div>
      <div class="card">
        <div class="card-label">Total Hallazgos</div>
        <div class="card-value">{_esc(len(findings))}</div>
        <div class="card-sub">{_esc(len(asset_scores))} archivos analizados</div>
      </div>
      <div class="card">
        <div class="card-label">Critical</div>
        <div class="card-value" style="color: var(--critical);">{_esc(critical_count)}</div>
        <div class="card-sub">Bloqueantes en CI/CD</div>
      </div>
      <div class="card">
        <div class="card-label">High</div>
        <div class="card-value" style="color: var(--high);">{_esc(high_count)}</div>
        <div class="card-sub">Riesgo elevado</div>
      </div>
      <div class="card">
        <div class="card-label">Medium</div>
        <div class="card-value" style="color: var(--medium);">{_esc(medium_count)}</div>
        <div class="card-sub">Endurecimiento requerido</div>
      </div>
      {''.join(module_cards)}
    </section>

    <h2>Postura por Activo Auditado (Vulnerable vs. Hardened)</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Archivo</th>
            <th>Módulo</th>
            <th class="num">Hallazgos</th>
            <th class="num">Críticos</th>
            <th>Nivel</th>
            <th class="num">Puntaje</th>
            <th>Estado</th>
          </tr>
        </thead>
        <tbody>
          {''.join(asset_rows)}
        </tbody>
      </table>
    </div>

    <h2>Resumen por Control CIS AWS Foundations Benchmark v3.0</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Control CIS</th>
            <th>Descripción</th>
            <th class="num">Hallazgos</th>
          </tr>
        </thead>
        <tbody>
          {''.join(cis_rows)}
        </tbody>
      </table>
    </div>

    <h2>Detalle de Hallazgos y Remediación</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Severidad</th>
            <th>CIS</th>
            <th>Módulo</th>
            <th>Hallazgo</th>
            <th>Objetivo</th>
            <th>Evidencia</th>
            <th>Remediación Recomendada</th>
          </tr>
        </thead>
        <tbody>
          {''.join(finding_rows)}
        </tbody>
      </table>
    </div>

    <footer>
      Auditoría estática 100% offline sobre políticas JSON y archivos Terraform HCL sintéticos (sin conexión a cuentas AWS reales). · Orlando Mo Chen (2026)
    </footer>
  </div>
</body>
</html>
"""


def write_html_report(audit_report: dict[str, Any], output_path: Path) -> Path:
    """Escribe el reporte HTML escapado en disco."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html_report(audit_report), encoding="utf-8")
    return output_path
