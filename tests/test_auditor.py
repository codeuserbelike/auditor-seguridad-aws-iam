"""Pruebas unitarias para el Auditor de Seguridad AWS IAM & Terraform (CIS AWS v3.0)."""

from __future__ import annotations

import shutil
from pathlib import Path

from main import main
from src.html_report import render_html_report
from src.iam_auditor import audit_iam_file, audit_iam_policy
from src.models import AssetScore, Finding, calculate_score, score_to_grade
from src.terraform_auditor import audit_terraform_file, audit_terraform_text

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_IAM = PROJECT_ROOT / "samples" / "iam_policies"
SAMPLES_TF = PROJECT_ROOT / "samples" / "terraform"


def test_iam_detects_admin_wildcard_and_privesc() -> None:
    """Detecta admin total (*:*), comodines de servicio, escalada de privilegios, MFA y exfiltración."""
    admin_findings = audit_iam_file(SAMPLES_IAM / "dev_admin_vulnerable.json")
    admin_controls = {f.cis_control for f in admin_findings}
    assert {"CIS-1.16", "CIS-1.16-SVC", "CIS-1.10-MFA", "CIS-EXFIL"}.issubset(admin_controls)
    assert any(f.cis_control == "CIS-1.16" and f.severity == "CRITICAL" for f in admin_findings)

    privesc_findings = audit_iam_file(SAMPLES_IAM / "ci_deploy_privesc.json")
    privesc_controls = {f.cis_control for f in privesc_findings}
    assert {"CIS-PRIVESC", "CIS-1.16-SVC", "CIS-1.10-MFA", "CIS-EXFIL"}.issubset(privesc_controls)
    assert sum(1 for f in privesc_findings if f.cis_control == "CIS-PRIVESC") == 2

    # Verifica que exigir aws:MultiFactorAuthPresent evita falso positivo en CIS-1.10-MFA
    mfa_protected_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "BillingWithMfa",
                "Effect": "Allow",
                "Action": ["billing:GetBillingData"],
                "Resource": "arn:aws:billing::111122223333:account",
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
            }
        ],
    }
    assert audit_iam_policy(mfa_protected_policy, "mfa_ok.json") == []


def test_iam_least_privilege_policy_has_zero_findings() -> None:
    """Una política IAM con principio de menor privilegio debe obtener 0 hallazgos y nota A."""
    findings = audit_iam_file(SAMPLES_IAM / "lambda_least_privilege_ok.json")
    assert findings == []
    assert calculate_score(findings) == 100
    assert score_to_grade(calculate_score(findings)) == "A"


def test_terraform_detects_open_sg_public_rds_and_insecure_s3() -> None:
    """Detecta S3 público/sin cifrar, SG abierto a 0.0.0.0/0 y ::/0, RDS inseguro y CloudTrail."""
    findings = audit_terraform_file(SAMPLES_TF / "infra_vulnerable.tf")
    controls = {f.cis_control for f in findings}

    assert {"CIS-2.1.4", "CIS-2.1.1", "CIS-5.2", "CIS-5.3", "CIS-2.3.1", "CIS-3.1"}.issubset(
        controls
    )
    assert any(f.cis_control == "CIS-5.2" and "22/SSH" in f.evidence for f in findings)
    assert any(f.cis_control == "CIS-5.2" and "5432/PostgreSQL" in f.evidence for f in findings)
    assert any(f.cis_control == "CIS-5.3" and "::/0" in f.evidence for f in findings)
    assert sum(1 for f in findings if f.cis_control == "CIS-2.3.1") == 2

    # También detecta ausencia total de aws_s3_bucket_public_access_block y aws_cloudtrail
    minimal_tf = """
    resource "aws_s3_bucket" "sin_proteccion" {
      bucket = "demo-sin-pab"
    }
    """
    minimal_controls = {f.cis_control for f in audit_terraform_text(minimal_tf, "minimal.tf")}
    assert {"CIS-2.1.4", "CIS-2.1.1", "CIS-3.1"}.issubset(minimal_controls)


def test_terraform_hardened_reference_has_zero_findings() -> None:
    """La infraestructura Terraform endurecida debe cumplir todos los controles con 0 hallazgos."""
    findings = audit_terraform_file(SAMPLES_TF / "infra_hardened.tf")
    assert findings == []
    assert calculate_score(findings) == 100
    assert score_to_grade(calculate_score(findings)) == "A"


def test_html_report_escapes_xss_payloads() -> None:
    """Todo texto dinámico inyectado en el reporte HTML debe escaparse estrictamente contra XSS."""
    xss_finding = Finding(
        module="IAM Policy Auditor",
        cis_control="CIS-1.16",
        cis_section="1. Identity & Access Management",
        title="Hallazgo <script>alert('xss')</script>",
        severity="CRITICAL",
        target='policy.json::<img src=x onerror="alert(1)">',
        evidence="Action=<script>document.cookie</script>",
        remediation="Restringir <svg/onload=alert(2)>",
    )
    report = {
        "benchmark": "CIS AWS Foundations Benchmark v3.0",
        "generated_at": "2026-01-01 00:00:00 UTC",
        "iam_dir": "<script>bad()</script>",
        "tf_dir": "samples/terraform",
        "global_score": 75,
        "global_grade": "C",
        "module_scores": {"IAM Policy Auditor": 75},
        "asset_scores": [
            AssetScore(
                asset="<b>malicious.json</b>",
                module="IAM Policy Auditor",
                findings_count=1,
                critical_count=1,
                score=75,
                grade="C",
            )
        ],
        "findings": [xss_finding],
    }

    html_output = render_html_report(report)
    assert "<script>alert('xss')</script>" not in html_output
    assert "<script>bad()</script>" not in html_output
    assert '<img src=x onerror="alert(1)">' not in html_output
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_output
    assert "&lt;b&gt;malicious.json&lt;/b&gt;" in html_output


def test_cli_fail_on_critical_exit_codes(tmp_path: Path) -> None:
    """--fail-on-critical devuelve 1 ante hallazgos CRITICAL y 0 sobre activos endurecidos."""
    out_html = tmp_path / "reporte.html"
    out_json = tmp_path / "resumen.json"

    # 1. Sobre samples completos (incluye vulnerables): debe bloquear con exit code 1
    rc_blocked = main(
        [
            "--iam-dir",
            str(SAMPLES_IAM),
            "--tf-dir",
            str(SAMPLES_TF),
            "--output-html",
            str(out_html),
            "--output-json",
            str(out_json),
            "--no-charts",
            "--fail-on-critical",
        ]
    )
    assert rc_blocked == 1
    assert out_html.exists()
    assert out_json.exists()

    # 2. Sobre directorio solo con archivos endurecidos: debe aprobar con exit code 0
    clean_iam = tmp_path / "clean_iam"
    clean_tf = tmp_path / "clean_tf"
    clean_iam.mkdir()
    clean_tf.mkdir()
    shutil.copy2(SAMPLES_IAM / "lambda_least_privilege_ok.json", clean_iam)
    shutil.copy2(SAMPLES_TF / "infra_hardened.tf", clean_tf)

    rc_passed = main(
        [
            "--iam-dir",
            str(clean_iam),
            "--tf-dir",
            str(clean_tf),
            "--output-html",
            str(tmp_path / "reporte_clean.html"),
            "--output-json",
            str(tmp_path / "resumen_clean.json"),
            "--no-charts",
            "--fail-on-critical",
        ]
    )
    assert rc_passed == 0
