"""Módulo 1: Auditor offline de políticas AWS IAM (JSON) mapeado a CIS AWS v3.0."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from src.models import AssetScore, Finding, calculate_score, score_to_grade

MODULE_NAME = "IAM Policy Auditor"
CIS_IAM_SECTION = "1. Identity & Access Management"

# Patrón para comodines de servicio como iam:*, s3:*, ec2:*, rds:*
SERVICE_WILDCARD_RE = re.compile(r"^[a-z0-9-]+:\*$", re.IGNORECASE)

# Acciones críticas de escalada de privilegios en AWS IAM / STS
PRIVESC_ACTIONS: frozenset[str] = frozenset(
    {
        "iam:passrole",
        "iam:createpolicyversion",
        "iam:attachuserpolicy",
        "iam:attachrolepolicy",
        "iam:attachgrouppolicy",
        "iam:putuserpolicy",
        "iam:putrolepolicy",
        "iam:setdefaultpolicyversion",
        "iam:updateassumerolepolicy",
        "sts:assumerole",
    }
)

# Acciones de lectura/descifrado con riesgo de exfiltración masiva sobre Resource: "*"
EXFIL_ACTIONS: frozenset[str] = frozenset(
    {
        "kms:decrypt",
        "kms:generatedatakey",
        "kms:generatedatakeywithoutplaintext",
        "secretsmanager:getsecretvalue",
        "ssm:getparameter",
        "ssm:getparameters",
        "ssm:getparametersbypath",
        "s3:getobject",
    }
)

# Prefijos de acciones sensibles de IAM y Facturación que requieren MFA
MFA_SENSITIVE_PREFIXES: tuple[str, ...] = (
    "iam:create",
    "iam:delete",
    "iam:attach",
    "iam:detach",
    "iam:put",
    "iam:update",
    "iam:passrole",
    "iam:deactivate",
    "iam:*",
    "billing:",
    "aws-portal:",
    "account:",
    "organizations:",
)


def _as_list(value: Any) -> list[str]:
    """Normaliza un campo IAM que puede ser string único o lista de strings."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value.strip()]
    if isinstance(value, list):
        return [str(item).strip() for item in value if item is not None]
    return [str(value).strip()]


def _has_wildcard_resource(resources: list[str]) -> bool:
    """Retorna True si la lista de recursos incluye comodín global '*' o '*:*'."""
    return any(res in {"*", "*:*"} for res in resources)


def _has_mfa_condition(condition: Any) -> bool:
    """Verifica si el bloque Condition exige aws:MultiFactorAuthPresent = true."""
    if not isinstance(condition, dict):
        return False

    for operator_map in condition.values():
        if not isinstance(operator_map, dict):
            continue
        for key, raw_val in operator_map.items():
            if str(key).strip().lower() != "aws:multifactorauthpresent":
                continue
            values = raw_val if isinstance(raw_val, list) else [raw_val]
            for item in values:
                if item is True or str(item).strip().lower() == "true":
                    return True
    return False


def _is_mfa_sensitive_action(action_lower: str) -> bool:
    """Determina si una acción de IAM/Billing o admin total debería requerir MFA."""
    if action_lower in {"*", "*:*"}:
        return True
    return any(action_lower.startswith(prefix) for prefix in MFA_SENSITIVE_PREFIXES)


def audit_iam_policy(
    policy: dict[str, Any],
    source_name: str = "inline_policy.json",
) -> list[Finding]:
    """Audita un documento de política AWS IAM (dict JSON) contra controles CIS AWS v3.0."""
    findings: list[Finding] = []
    raw_statements = policy.get("Statement", [])
    statements = [raw_statements] if isinstance(raw_statements, dict) else list(raw_statements)

    for idx, stmt in enumerate(statements, start=1):
        if not isinstance(stmt, dict):
            continue

        effect = str(stmt.get("Effect", "")).strip().lower()
        if effect != "allow":
            continue

        sid = str(stmt.get("Sid") or f"Statement#{idx}")
        target = f"{source_name}::{sid}"
        actions = _as_list(stmt.get("Action"))
        actions_lower = [act.lower() for act in actions]
        resources = _as_list(stmt.get("Resource"))
        condition = stmt.get("Condition")
        has_condition = isinstance(condition, dict) and len(condition) > 0
        wildcard_res = _has_wildcard_resource(resources)

        # 1. CIS-1.16 (CRITICAL): Privilegios de administrador total (Action: "*" + Resource: "*")
        if any(act in {"*", "*:*"} for act in actions_lower) and wildcard_res:
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    cis_control="CIS-1.16",
                    cis_section=CIS_IAM_SECTION,
                    title="Privilegios administrativos totales (Action '*' en Resource '*')",
                    severity="CRITICAL",
                    target=target,
                    evidence="Effect=Allow, Action=['*'], Resource=['*']",
                    remediation=(
                        "Aplicar principio de menor privilegio (Least Privilege): reemplazar "
                        "'*' por acciones específicas del servicio y ARNs acotados."
                    ),
                )
            )

        # 2. CIS-1.16-SVC (HIGH): Comodines de servicio (iam:*, s3:*, ec2:*) sobre Resource: "*"
        svc_wildcards = [
            act for act in actions if SERVICE_WILDCARD_RE.match(act) and act != "*"
        ]
        if svc_wildcards and wildcard_res:
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    cis_control="CIS-1.16-SVC",
                    cis_section=CIS_IAM_SECTION,
                    title="Acciones comodín de servicio sobre todos los recursos ('*')",
                    severity="HIGH",
                    target=target,
                    evidence=f"Actions={svc_wildcards} sobre Resource='*'",
                    remediation=(
                        "Restringir las acciones a los verbos estrictamente necesarios "
                        "(ej. s3:GetObject) y limitar el campo Resource al ARN exacto."
                    ),
                )
            )

        # 3. CIS-PRIVESC (CRITICAL): Vectores de escalada de privilegios sin Condition
        privesc_hits = [act for act in actions if act.lower() in PRIVESC_ACTIONS]
        if privesc_hits and wildcard_res and not has_condition:
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    cis_control="CIS-PRIVESC",
                    cis_section=CIS_IAM_SECTION,
                    title="Vector de escalada de privilegios IAM/STS sin restricciones",
                    severity="CRITICAL",
                    target=target,
                    evidence=f"Actions={privesc_hits} en Resource='*' sin bloque Condition",
                    remediation=(
                        "Limitar el ARN de roles/políticas permitidos, añadir condiciones como "
                        "iam:PassedToService o aws:PrincipalOrgID y usar Permissions Boundaries."
                    ),
                )
            )

        # 4. CIS-1.10-MFA (MEDIUM): Acciones sensibles de IAM o Facturación sin MFA
        mfa_hits = [act for act in actions if _is_mfa_sensitive_action(act.lower())]
        if mfa_hits and not _has_mfa_condition(condition):
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    cis_control="CIS-1.10-MFA",
                    cis_section=CIS_IAM_SECTION,
                    title="Acciones sensibles de IAM/Facturación permitidas sin MFA",
                    severity="MEDIUM",
                    target=target,
                    evidence=f"Actions={mfa_hits} sin Condition aws:MultiFactorAuthPresent=true",
                    remediation=(
                        "Agregar Condition {'Bool': {'aws:MultiFactorAuthPresent': 'true'}} "
                        "para proteger operaciones administrativas y de facturación."
                    ),
                )
            )

        # 5. CIS-EXFIL (HIGH): Lectura/descifrado amplio (kms:Decrypt, secretsmanager:GetSecretValue) en '*'
        exfil_hits = [act for act in actions if act.lower() in EXFIL_ACTIONS]
        if exfil_hits and wildcard_res:
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    cis_control="CIS-EXFIL",
                    cis_section=CIS_IAM_SECTION,
                    title="Lectura o descifrado masivo de secretos/claves sobre Resource '*'",
                    severity="HIGH",
                    target=target,
                    evidence=f"Actions={exfil_hits} con acceso global Resource='*'",
                    remediation=(
                        "Acotar Resource al ARN específico de la clave KMS o del secreto en "
                        "Secrets Manager y restringir con condiciones como kms:ViaService."
                    ),
                )
            )

    return findings


def audit_iam_file(file_path: Path) -> list[Finding]:
    """Carga un archivo JSON de política IAM y ejecuta las reglas de auditoría."""
    raw_text = file_path.read_text(encoding="utf-8")
    policy = json.loads(raw_text)
    if not isinstance(policy, dict):
        raise ValueError(f"La política IAM en {file_path.name} debe ser un objeto JSON.")
    return audit_iam_policy(policy, source_name=file_path.name)


def audit_iam_directory(directory: Path) -> tuple[list[Finding], list[AssetScore]]:
    """Audita todos los archivos .json en un directorio de políticas IAM."""
    all_findings: list[Finding] = []
    asset_scores: list[AssetScore] = []

    if not directory.exists():
        return all_findings, asset_scores

    for json_file in sorted(directory.glob("*.json")):
        file_findings = audit_iam_file(json_file)
        all_findings.extend(file_findings)

        score = calculate_score(file_findings)
        critical_count = sum(1 for f in file_findings if f.severity == "CRITICAL")
        asset_scores.append(
            AssetScore(
                asset=json_file.name,
                module=MODULE_NAME,
                findings_count=len(file_findings),
                critical_count=critical_count,
                score=score,
                grade=score_to_grade(score),
            )
        )

    return all_findings, asset_scores
