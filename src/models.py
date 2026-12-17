"""Modelos de datos y cálculo de postura de seguridad para CIS AWS Benchmark v3.0."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

# Penalización por severidad sobre una escala base de 100 puntos
SEVERITY_PENALTIES: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}

# Etiquetas legibles en español para controles CIS AWS Foundations Benchmark v3.0
CIS_CONTROL_LABELS: dict[str, str] = {
    "CIS-1.16": "CIS-1.16 · Admin total (*:*)",
    "CIS-1.16-SVC": "CIS-1.16-SVC · Comodín de servicio",
    "CIS-PRIVESC": "CIS-PRIVESC · Escalada de privilegios",
    "CIS-1.10-MFA": "CIS-1.10-MFA · Acción sensible sin MFA",
    "CIS-EXFIL": "CIS-EXFIL · Lectura/descifrado en *",
    "CIS-2.1.4": "CIS-2.1.4 · S3 acceso público",
    "CIS-2.1.1": "CIS-2.1.1 · S3 sin cifrado SSE",
    "CIS-2.3.1": "CIS-2.3.1 · RDS público o sin cifrar",
    "CIS-3.1": "CIS-3.1 · CloudTrail / validación logs",
    "CIS-5.2": "CIS-5.2 · SG 0.0.0.0/0 (SSH/DB)",
    "CIS-5.3": "CIS-5.3 · SG RDP / IPv6 ::/0",
}


@dataclass(frozen=True)
class Finding:
    """Representa un hallazgo individual mapeado a CIS AWS Foundations Benchmark v3.0."""

    module: str
    cis_control: str
    cis_section: str
    title: str
    severity: str
    target: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        """Serializa el hallazgo a un diccionario compatible con JSON."""
        return asdict(self)


@dataclass(frozen=True)
class AssetScore:
    """Resumen de postura de seguridad para un archivo auditado (IAM o Terraform)."""

    asset: str
    module: str
    findings_count: int
    critical_count: int
    score: int
    grade: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa el resultado del activo a diccionario."""
        return asdict(self)


def calculate_score(findings: list[Finding]) -> int:
    """Calcula el puntaje de postura de seguridad entre 0 y 100 según hallazgos."""
    penalty = sum(SEVERITY_PENALTIES.get(f.severity.upper(), 0) for f in findings)
    return max(0, 100 - penalty)


def score_to_grade(score: int) -> str:
    """Convierte un puntaje numérico (0-100) a calificación alfabética (A-F)."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"
