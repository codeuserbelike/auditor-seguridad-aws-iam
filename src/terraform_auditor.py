"""Módulo 2: Escáner IaC en Python puro para archivos Terraform (.tf) mapeado a CIS AWS v3.0."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from src.models import AssetScore, Finding, calculate_score, score_to_grade

MODULE_NAME = "Terraform IaC Scanner"
CIS_STORAGE_SECTION = "2. Storage & Databases"
CIS_LOGGING_SECTION = "3. Logging"
CIS_NETWORK_SECTION = "5. Networking"

# ACLs de S3 que exponen objetos públicamente
PUBLIC_S3_ACLS: frozenset[str] = frozenset(
    {"public-read", "public-read-write", "authenticated-read", "website"}
)

# Banderas obligatorias en aws_s3_bucket_public_access_block (CIS 2.1.4)
S3_PAB_FLAGS: tuple[str, ...] = (
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
)

# Puertos administrativos y de bases de datos que nunca deben exponerse a 0.0.0.0/0 o ::/0
SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH",
    3389: "RDP",
    5432: "PostgreSQL",
    3306: "MySQL",
    6379: "Redis",
}

RESOURCE_HEADER_RE = re.compile(r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{')
NESTED_BLOCK_RE = re.compile(r"(?:^|\n)\s*([a-zA-Z0-9_]+)\s*\{")


@dataclass(frozen=True)
class TerraformResource:
    """Representa un bloque resource \"<type>\" \"<name>\" { ... } extraído de HCL."""

    resource_type: str
    name: str
    body: str


def _strip_hcl_comments(text: str) -> str:
    """Elimina comentarios HCL (#, //, /* */) respetando cadenas entre comillas."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False

    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1

    return "".join(out)


def _extract_brace_body(text: str, open_brace_idx: int) -> tuple[str, int]:
    """Extrae el contenido interno entre llaves balanceadas '{ ... }' ignorando strings."""
    depth = 0
    in_string = False
    i = open_brace_idx
    n = len(text)

    while i < n:
        ch = text[i]
        if in_string:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[open_brace_idx + 1 : i], i + 1
        i += 1

    return text[open_brace_idx + 1 :], n


def parse_terraform_resources(hcl_text: str) -> list[TerraformResource]:
    """Extrae todos los bloques resource de un archivo Terraform .tf."""
    clean_text = _strip_hcl_comments(hcl_text)
    resources: list[TerraformResource] = []
    pos = 0

    while pos < len(clean_text):
        match = RESOURCE_HEADER_RE.search(clean_text, pos)
        if not match:
            break
        res_type, res_name = match.group(1), match.group(2)
        open_idx = match.end() - 1
        body, next_pos = _extract_brace_body(clean_text, open_idx)
        resources.append(TerraformResource(res_type, res_name, body))
        pos = next_pos

    return resources


def _extract_nested_blocks(body: str, block_name: str) -> list[str]:
    """Extrae el cuerpo de todos los sub-bloques con nombre dado (ej. ingress { ... })."""
    blocks: list[str] = []
    pos = 0
    while pos < len(body):
        match = NESTED_BLOCK_RE.search(body, pos)
        if not match:
            break
        name = match.group(1)
        open_idx = match.end() - 1
        inner, next_pos = _extract_brace_body(body, open_idx)
        if name == block_name:
            blocks.append(inner)
        pos = next_pos
    return blocks


def _get_attr(body: str, attr_name: str) -> str | None:
    """Obtiene el valor escalar de un atributo HCL simple (string, bool, int o referencia)."""
    pattern = re.compile(rf"(?:^|\n)\s*{re.escape(attr_name)}\s*=\s*([^\n]+)")
    match = pattern.search(body)
    if not match:
        return None
    raw = match.group(1).strip()
    if raw.startswith('"') and raw.endswith('"'):
        return raw[1:-1]
    return raw


def _get_list_attr(body: str, attr_name: str) -> list[str]:
    """Extrae una lista de strings HCL (ej. cidr_blocks = [\"0.0.0.0/0\"])."""
    pattern = re.compile(rf"(?:^|\n)\s*{re.escape(attr_name)}\s*=\s*\[([^\]]*)\]", re.DOTALL)
    match = pattern.search(body)
    if not match:
        return []
    return re.findall(r'"([^"]+)"', match.group(1))


def _references_bucket(bucket_expr: str | None, bucket_res: TerraformResource) -> bool:
    """Comprueba si un atributo bucket apunta a un aws_s3_bucket específico."""
    if not bucket_expr:
        return False
    ref_prefix = f"aws_s3_bucket.{bucket_res.name}."
    if ref_prefix in bucket_expr:
        return True
    literal_name = _get_attr(bucket_res.body, "bucket")
    return bool(literal_name and bucket_expr == literal_name)


def _exposed_sensitive_ports(
    from_port_raw: str | None,
    to_port_raw: str | None,
    protocol_raw: str | None,
) -> list[tuple[int, str]]:
    """Determina qué puertos sensibles (SSH/RDP/DB) caen dentro de una regla ingress."""
    protocol = (protocol_raw or "").strip().lower()
    try:
        from_port = int(from_port_raw) if from_port_raw is not None else 0
        to_port = int(to_port_raw) if to_port_raw is not None else 0
    except ValueError:
        return []

    if protocol == "-1" or (from_port == 0 and to_port == 0):
        return sorted(SENSITIVE_PORTS.items())

    low, high = min(from_port, to_port), max(from_port, to_port)
    return [(port, label) for port, label in sorted(SENSITIVE_PORTS.items()) if low <= port <= high]


def _audit_s3_resources(
    resources: list[TerraformResource],
    source_name: str,
) -> list[Finding]:
    """Audita buckets S3 contra CIS-2.1.4 (acceso público) y CIS-2.1.1 (cifrado SSE)."""
    findings: list[Finding] = []
    buckets = [r for r in resources if r.resource_type == "aws_s3_bucket"]
    pabs = [r for r in resources if r.resource_type == "aws_s3_bucket_public_access_block"]
    sses = [
        r for r in resources if r.resource_type == "aws_s3_bucket_server_side_encryption_configuration"
    ]
    acls = [r for r in resources if r.resource_type == "aws_s3_bucket_acl"]

    for bucket in buckets:
        target = f"{source_name}::aws_s3_bucket.{bucket.name}"

        # 1a. CIS-2.1.4: ACL público en el bucket o en aws_s3_bucket_acl asociado
        inline_acl = (_get_attr(bucket.body, "acl") or "").lower()
        linked_acls = [
            (_get_attr(a.body, "acl") or "").lower()
            for a in acls
            if _references_bucket(_get_attr(a.body, "bucket"), bucket)
        ]
        bad_acls = [acl for acl in [inline_acl, *linked_acls] if acl in PUBLIC_S3_ACLS]
        if bad_acls:
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    cis_control="CIS-2.1.4",
                    cis_section=CIS_STORAGE_SECTION,
                    title="Bucket S3 configurado con ACL público",
                    severity="CRITICAL",
                    target=target,
                    evidence=f"acl = '{bad_acls[0]}' expone objetos a lectura/escritura pública",
                    remediation=(
                        "Eliminar el ACL público (usar 'private' o deshabilitar ACLs con "
                        "BucketOwnerEnforced) y bloquear acceso público a nivel de bucket."
                    ),
                )
            )

        # 1b. CIS-2.1.4: aws_s3_bucket_public_access_block ausente o con valores en false
        matching_pabs = [
            p for p in pabs if _references_bucket(_get_attr(p.body, "bucket"), bucket)
        ]
        if not matching_pabs:
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    cis_control="CIS-2.1.4",
                    cis_section=CIS_STORAGE_SECTION,
                    title="Bucket S3 sin bloque aws_s3_bucket_public_access_block",
                    severity="CRITICAL",
                    target=target,
                    evidence="No se encontró recurso aws_s3_bucket_public_access_block asociado",
                    remediation=(
                        "Añadir aws_s3_bucket_public_access_block con los 4 parámetros "
                        "(block_public_acls, block_public_policy, ignore_public_acls, "
                        "restrict_public_buckets) en true."
                    ),
                )
            )
        else:
            pab = matching_pabs[0]
            disabled_flags = [
                flag
                for flag in S3_PAB_FLAGS
                if (_get_attr(pab.body, flag) or "").lower() != "true"
            ]
            if disabled_flags:
                findings.append(
                    Finding(
                        module=MODULE_NAME,
                        cis_control="CIS-2.1.4",
                        cis_section=CIS_STORAGE_SECTION,
                        title="Bloqueo de acceso público S3 incompleto o deshabilitado",
                        severity="CRITICAL",
                        target=f"{source_name}::aws_s3_bucket_public_access_block.{pab.name}",
                        evidence=f"Parámetros no activos (= false/omitidos): {', '.join(disabled_flags)}",
                        remediation=(
                            "Establecer en true los cuatro controles de "
                            "aws_s3_bucket_public_access_block para prevenir fugas de datos."
                        ),
                    )
                )

        # 2. CIS-2.1.1: Cifrado en reposo SSE ausente
        has_linked_sse = any(
            _references_bucket(_get_attr(s.body, "bucket"), bucket) for s in sses
        )
        has_inline_sse = bool(
            _extract_nested_blocks(bucket.body, "server_side_encryption_configuration")
        )
        if not has_linked_sse and not has_inline_sse:
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    cis_control="CIS-2.1.1",
                    cis_section=CIS_STORAGE_SECTION,
                    title="Bucket S3 sin cifrado en reposo explícito (SSE-KMS / AES256)",
                    severity="HIGH",
                    target=target,
                    evidence="Falta recurso aws_s3_bucket_server_side_encryption_configuration",
                    remediation=(
                        "Declarar aws_s3_bucket_server_side_encryption_configuration con "
                        "sse_algorithm = 'aws:kms' y bucket_key_enabled = true."
                    ),
                )
            )

    return findings


def _audit_security_groups(
    resources: list[TerraformResource],
    source_name: str,
) -> list[Finding]:
    """Audita reglas ingress de Security Groups contra CIS-5.2 y CIS-5.3."""
    findings: list[Finding] = []
    sg_resources = [r for r in resources if r.resource_type == "aws_security_group"]
    standalone_rules = [
        r
        for r in resources
        if r.resource_type == "aws_security_group_rule"
        and (_get_attr(r.body, "type") or "").lower() == "ingress"
    ]

    rule_sources: list[tuple[str, str]] = []
    for sg in sg_resources:
        for idx, ingress_body in enumerate(_extract_nested_blocks(sg.body, "ingress"), start=1):
            rule_sources.append((f"{source_name}::aws_security_group.{sg.name}[ingress#{idx}]", ingress_body))
    for rule in standalone_rules:
        rule_sources.append((f"{source_name}::aws_security_group_rule.{rule.name}", rule.body))

    for target, rule_body in rule_sources:
        exposed = _exposed_sensitive_ports(
            _get_attr(rule_body, "from_port"),
            _get_attr(rule_body, "to_port"),
            _get_attr(rule_body, "protocol"),
        )
        if not exposed:
            continue

        cidrs_v4 = _get_list_attr(rule_body, "cidr_blocks")
        cidrs_v6 = _get_list_attr(rule_body, "ipv6_cidr_blocks")
        ports_desc = ", ".join(f"{p}/{name}" for p, name in exposed)

        if "0.0.0.0/0" in cidrs_v4:
            # CIS-5.3 cubre RDP (3389); CIS-5.2 cubre SSH (22) y puertos de BD (5432/3306/6379)
            only_rdp = [p for p, _ in exposed] == [3389]
            cis_id = "CIS-5.3" if only_rdp else "CIS-5.2"
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    cis_control=cis_id,
                    cis_section=CIS_NETWORK_SECTION,
                    title=f"Security Group expone puertos sensibles ({ports_desc}) a 0.0.0.0/0",
                    severity="CRITICAL",
                    target=target,
                    evidence=f"ingress cidr_blocks=['0.0.0.0/0'] en puertos {ports_desc}",
                    remediation=(
                        "Restringir cidr_blocks a subredes privadas internas (RFC 1918) o "
                        "reemplazar acceso SSH/RDP por AWS Systems Manager Session Manager."
                    ),
                )
            )

        if "::/0" in cidrs_v6:
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    cis_control="CIS-5.3",
                    cis_section=CIS_NETWORK_SECTION,
                    title=f"Security Group expone puertos sensibles ({ports_desc}) a IPv6 ::/0",
                    severity="CRITICAL",
                    target=target,
                    evidence=f"ingress ipv6_cidr_blocks=['::/0'] en puertos {ports_desc}",
                    remediation=(
                        "Eliminar '::/0' de ipv6_cidr_blocks y limitar la conectividad de red "
                        "únicamente a Security Groups o CIDRs corporativos autorizados."
                    ),
                )
            )

    return findings


def _audit_rds_instances(
    resources: list[TerraformResource],
    source_name: str,
) -> list[Finding]:
    """Audita instancias RDS contra CIS-2.3.1 (acceso público y cifrado en reposo)."""
    findings: list[Finding] = []
    for db in (r for r in resources if r.resource_type == "aws_db_instance"):
        target = f"{source_name}::aws_db_instance.{db.name}"

        if (_get_attr(db.body, "publicly_accessible") or "").lower() == "true":
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    cis_control="CIS-2.3.1",
                    cis_section=CIS_STORAGE_SECTION,
                    title="Instancia RDS expuesta públicamente a Internet",
                    severity="CRITICAL",
                    target=target,
                    evidence="publicly_accessible = true en aws_db_instance",
                    remediation=(
                        "Configurar publicly_accessible = false y desplegar la base de datos "
                        "únicamente en subredes privadas sin ruta directa a Internet Gateway."
                    ),
                )
            )

        if (_get_attr(db.body, "storage_encrypted") or "").lower() != "true":
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    cis_control="CIS-2.3.1",
                    cis_section=CIS_STORAGE_SECTION,
                    title="Instancia RDS sin cifrado de almacenamiento en reposo",
                    severity="CRITICAL",
                    target=target,
                    evidence="storage_encrypted = false (u omitido) en aws_db_instance",
                    remediation=(
                        "Activar storage_encrypted = true y asociar una clave KMS administrada "
                        "por el cliente (kms_key_id) para proteger datos bancarios."
                    ),
                )
            )

    return findings


def _audit_cloudtrail(
    resources: list[TerraformResource],
    source_name: str,
) -> list[Finding]:
    """Audita trazabilidad CloudTrail contra CIS-3.1."""
    findings: list[Finding] = []
    if not resources:
        return findings

    trails = [r for r in resources if r.resource_type == "aws_cloudtrail"]
    if not trails:
        findings.append(
            Finding(
                module=MODULE_NAME,
                cis_control="CIS-3.1",
                cis_section=CIS_LOGGING_SECTION,
                title="Recurso aws_cloudtrail ausente en la infraestructura",
                severity="MEDIUM",
                target=f"{source_name}::account_logging",
                evidence="No se definió ningún recurso aws_cloudtrail en el archivo Terraform",
                remediation=(
                    "Definir un aws_cloudtrail multi-región con enable_log_file_validation = true "
                    "para garantizar trazabilidad forense de eventos de API en AWS."
                ),
            )
        )
        return findings

    for trail in trails:
        if (_get_attr(trail.body, "enable_log_file_validation") or "").lower() != "true":
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    cis_control="CIS-3.1",
                    cis_section=CIS_LOGGING_SECTION,
                    title="CloudTrail sin validación criptográfica de integridad de logs",
                    severity="MEDIUM",
                    target=f"{source_name}::aws_cloudtrail.{trail.name}",
                    evidence="enable_log_file_validation = false (u omitido)",
                    remediation=(
                        "Configurar enable_log_file_validation = true para detectar alteraciones "
                        "o borrado indebido de registros de auditoría en S3."
                    ),
                )
            )

    return findings


def audit_terraform_text(hcl_text: str, source_name: str = "inline.tf") -> list[Finding]:
    """Audita el contenido HCL de un archivo Terraform contra reglas CIS AWS v3.0."""
    resources = parse_terraform_resources(hcl_text)
    findings: list[Finding] = []
    findings.extend(_audit_s3_resources(resources, source_name))
    findings.extend(_audit_security_groups(resources, source_name))
    findings.extend(_audit_rds_instances(resources, source_name))
    findings.extend(_audit_cloudtrail(resources, source_name))
    return findings


def audit_terraform_file(file_path: Path) -> list[Finding]:
    """Lee un archivo .tf local y ejecuta todas las reglas de auditoría IaC."""
    return audit_terraform_text(file_path.read_text(encoding="utf-8"), source_name=file_path.name)


def audit_terraform_directory(directory: Path) -> tuple[list[Finding], list[AssetScore]]:
    """Audita todos los archivos .tf de un directorio y calcula puntajes por archivo."""
    all_findings: list[Finding] = []
    asset_scores: list[AssetScore] = []

    if not directory.exists():
        return all_findings, asset_scores

    for tf_file in sorted(directory.glob("*.tf")):
        file_findings = audit_terraform_file(tf_file)
        all_findings.extend(file_findings)

        score = calculate_score(file_findings)
        critical_count = sum(1 for f in file_findings if f.severity == "CRITICAL")
        asset_scores.append(
            AssetScore(
                asset=tf_file.name,
                module=MODULE_NAME,
                findings_count=len(file_findings),
                critical_count=critical_count,
                score=score,
                grade=score_to_grade(score),
            )
        )

    return all_findings, asset_scores
