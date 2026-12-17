"""Generación de gráficos PNG de postura Cloud Security (CIS AWS v3.0) con Matplotlib."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from src.models import AssetScore, CIS_CONTROL_LABELS, Finding, SEVERITY_ORDER

# Paleta oscura de alto contraste consistente con reportes DevSecOps / CSPM
BG_COLOR = "#0f172a"
PANEL_COLOR = "#1e293b"
TEXT_COLOR = "#f8fafc"
MUTED_COLOR = "#94a3b8"
GRID_COLOR = "#334155"

SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#38bdf8",
    "INFO": "#94a3b8",
}


def _style_axes(ax: plt.Axes, fig: plt.Figure) -> None:
    """Aplica estilo oscuro uniforme a la figura y ejes."""
    fig.patch.set_facecolor(BG_COLOR)
    ax.set_facecolor(PANEL_COLOR)
    ax.tick_params(colors=TEXT_COLOR, labelsize=10)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("bottom", "left"):
        ax.spines[spine].set_color(GRID_COLOR)


def _score_color(score: int) -> str:
    """Devuelve color semántico según puntaje de postura 0-100."""
    if score >= 80:
        return "#22c55e"
    if score >= 60:
        return "#eab308"
    if score >= 40:
        return "#f97316"
    return "#ef4444"


def generate_severity_chart(findings: list[Finding], output_path: Path) -> Path:
    """Gráfico 1: Distribución de hallazgos por nivel de severidad."""
    severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    counts_map = Counter(f.severity.upper() for f in findings)
    values = [counts_map.get(sev, 0) for sev in severities]
    total = sum(values) or 1
    colors = [SEVERITY_COLORS[sev] for sev in severities]

    fig, ax = plt.subplots(figsize=(8.6, 4.8), dpi=150)
    _style_axes(ax, fig)

    bars = ax.bar(
        severities,
        values,
        color=colors,
        width=0.54,
        edgecolor=BG_COLOR,
        linewidth=1.2,
    )
    ax.yaxis.grid(True, linestyle="--", alpha=0.45, color=GRID_COLOR)
    ax.set_axisbelow(True)

    max_val = max(values) if values else 1
    ax.set_ylim(0, max(max_val * 1.25, 4))
    ax.set_ylabel("Cantidad de hallazgos", color=TEXT_COLOR, fontsize=11, fontweight="bold")
    ax.set_title(
        "Distribución de Hallazgos AWS CIS v3.0 por Severidad",
        color=TEXT_COLOR,
        fontsize=13,
        fontweight="bold",
        pad=14,
    )

    for bar, val in zip(bars, values):
        pct = (val / total) * 100
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            val + max(max_val * 0.03, 0.15),
            f"{val} ({pct:.0f}%)",
            ha="center",
            va="bottom",
            color=TEXT_COLOR,
            fontsize=10,
            fontweight="bold",
        )

    fig.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_cis_controls_chart(findings: list[Finding], output_path: Path) -> Path:
    """Gráfico 2: Hallazgos agrupados por control CIS AWS Foundations Benchmark v3.0."""
    rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
    counts = Counter(f.cis_control for f in findings)

    # Determina la severidad más alta registrada para cada control CIS
    control_severity: dict[str, str] = {}
    for finding in findings:
        prev = control_severity.get(finding.cis_control)
        if prev is None or rank.get(finding.severity, 99) < rank.get(prev, 99):
            control_severity[finding.cis_control] = finding.severity

    items = sorted(
        counts.items(),
        key=lambda item: (item[1], -rank.get(control_severity.get(item[0], "INFO"), 99), item[0]),
    )

    fig, ax = plt.subplots(figsize=(9.8, 5.4), dpi=150)
    _style_axes(ax, fig)

    if not items:
        ax.text(
            0.5,
            0.5,
            "Sin hallazgos CIS AWS v3.0 detectados",
            ha="center",
            va="center",
            color="#22c55e",
            fontsize=13,
            fontweight="bold",
            transform=ax.transAxes,
        )
        ax.set_xticks([])
        ax.set_yticks([])
    else:
        labels = [CIS_CONTROL_LABELS.get(ctrl, ctrl) for ctrl, _ in items]
        values = [cnt for _, cnt in items]
        colors = [SEVERITY_COLORS.get(control_severity.get(ctrl, "INFO"), "#38bdf8") for ctrl, _ in items]

        bars = ax.barh(labels, values, color=colors, height=0.62, edgecolor=BG_COLOR, linewidth=1.0)
        ax.xaxis.grid(True, linestyle="--", alpha=0.45, color=GRID_COLOR)
        ax.set_axisbelow(True)

        max_val = max(values)
        upper = max(max_val + 1, 4)
        ax.set_xlim(0, upper + 0.35)
        ax.set_xticks(range(0, upper + 1))
        ax.set_xlabel("Hallazgos detectados", color=TEXT_COLOR, fontsize=11, fontweight="bold")

        for bar, val, (ctrl, _) in zip(bars, values, items):
            sev = control_severity.get(ctrl, "INFO")
            ax.text(
                val + 0.08,
                bar.get_y() + bar.get_height() / 2,
                f"{val} ({sev})",
                ha="left",
                va="center",
                color=TEXT_COLOR,
                fontsize=9.5,
                fontweight="bold",
            )

    fig.suptitle(
        "Mapeo de Hallazgos por Control — CIS AWS Foundations Benchmark v3.0",
        color=TEXT_COLOR,
        fontsize=12.5,
        fontweight="bold",
        y=0.96,
    )

    fig.tight_layout(rect=(0.0, 0.0, 1.0, 0.92))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_posture_comparison_chart(
    asset_scores: list[AssetScore],
    output_path: Path,
) -> Path:
    """Gráfico 3: Comparativa de postura de seguridad (0-100) — Activos Vulnerables vs Hardened."""
    ordered = sorted(asset_scores, key=lambda item: (item.score, item.asset))

    fig, ax = plt.subplots(figsize=(10.0, 5.2), dpi=150)
    _style_axes(ax, fig)

    if not ordered:
        ax.text(
            0.5,
            0.5,
            "No se auditaron archivos IAM ni Terraform",
            ha="center",
            va="center",
            color=MUTED_COLOR,
            fontsize=12,
            transform=ax.transAxes,
        )
        ax.set_xticks([])
        ax.set_yticks([])
    else:
        labels = [
            f"{item.asset}\n({'IAM' if 'IAM' in item.module else 'Terraform'})"
            for item in ordered
        ]
        scores = [item.score for item in ordered]
        colors = [_score_color(item.score) for item in ordered]

        # Barras horizontales con visibilidad garantizada incluso para puntaje 0
        display_widths = [max(score, 1.2) for score in scores]
        bars = ax.barh(
            labels,
            display_widths,
            color=colors,
            height=0.58,
            edgecolor=BG_COLOR,
            linewidth=1.1,
        )

        ax.axvline(
            80,
            color="#38bdf8",
            linestyle="--",
            linewidth=1.4,
            alpha=0.9,
            label="Umbral recomendado (80 / B)",
        )
        ax.xaxis.grid(True, linestyle="--", alpha=0.4, color=GRID_COLOR)
        ax.set_axisbelow(True)
        ax.set_xlim(0, 146)
        ax.set_xticks([0, 20, 40, 60, 80, 100])
        ax.set_xlabel("Puntaje de Postura Cloud Security (0–100)", color=TEXT_COLOR, fontsize=11, fontweight="bold")

        for bar, item in zip(bars, ordered):
            x_pos = max(item.score, 1.2) + 2.2
            status_tag = "HARDENED" if item.findings_count == 0 else f"{item.findings_count} hallazgos"
            ax.text(
                x_pos,
                bar.get_y() + bar.get_height() / 2,
                f"{item.score}/100 ({item.grade}) · {status_tag}",
                ha="left",
                va="center",
                color=TEXT_COLOR,
                fontsize=9.5,
                fontweight="bold",
            )

        legend = ax.legend(loc="lower right", facecolor=BG_COLOR, edgecolor=GRID_COLOR, fontsize=9.5)
        for text in legend.get_texts():
            text.set_color(TEXT_COLOR)

    fig.suptitle(
        "Postura de Seguridad Cloud: Activos Vulnerables vs. Referencia Hardened",
        color=TEXT_COLOR,
        fontsize=12.5,
        fontweight="bold",
        y=0.96,
    )

    fig.tight_layout(rect=(0.0, 0.0, 1.0, 0.92))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_all_charts(
    findings: list[Finding],
    asset_scores: list[AssetScore],
    charts_dir: Path,
) -> list[Path]:
    """Genera los 3 gráficos ejecutivos del auditor en el directorio indicado."""
    charts_dir.mkdir(parents=True, exist_ok=True)
    return [
        generate_severity_chart(findings, charts_dir / "01_hallazgos_por_severidad.png"),
        generate_cis_controls_chart(findings, charts_dir / "02_controles_cis_aws.png"),
        generate_posture_comparison_chart(
            asset_scores, charts_dir / "03_postura_vulnerable_vs_hardened.png"
        ),
    ]
