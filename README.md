# Auditor de Seguridad AWS IAM, S3 y Terraform — CIS AWS Benchmark v3.0

[![CI](https://github.com/codeuserbelike/auditor-seguridad-aws-iam/actions/workflows/ci.yml/badge.svg)](https://github.com/codeuserbelike/auditor-seguridad-aws-iam/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.14-3776AB?logo=python&logoColor=white)
![CIS AWS](https://img.shields.io/badge/CIS%20AWS-Benchmark%20v3.0-f97316)
![DevSecOps](https://img.shields.io/badge/DevSecOps-CSPM%20%26%20IaC-0ea5e9)
![License: MIT](https://img.shields.io/badge/License-MIT-22c55e)

Herramienta **100% offline y defensiva** de **Cloud Security Posture Management (CSPM)** y **Seguridad IaC (Shift-Left)** en Python puro para auditar políticas **AWS IAM (JSON)** e infraestructura **Terraform (`.tf` HCL)** contra controles críticos del **CIS AWS Foundations Benchmark v3.0**, con motor de puntuación `0–100 (A–F)`, gráficos ejecutivos, reporte HTML en modo oscuro protegido contra XSS y compuerta **DevSecOps CI Gate** (`--fail-on-critical`).

---

## El Problema en Cloud Security y DevSecOps

La mayoría de las brechas de datos en nube pública no se originan en vulnerabilidades del proveedor (AWS), sino en errores de configuración bajo el **Modelo de Responsabilidad Compartida** antes del despliegue:

1. **Políticas IAM sobre-permisivas y escalada de privilegios (`CIS 1.x`)**: permisos administrativos totales (`Action: "*"` sobre `Resource: "*"`), comodines de servicio (`iam:*`, `s3:*`, `ec2:*`), vectores de escalada como `iam:PassRole` o `iam:CreatePolicyVersion` sin bloque `Condition`, acciones sensibles sin MFA (`aws:MultiFactorAuthPresent`) y descifrado masivo (`kms:Decrypt`, `secretsmanager:GetSecretValue`) sobre `*`.
2. **Almacenamiento y bases de datos expuestas (`CIS 2.x`)**: buckets S3 con `acl = "public-read"`, `aws_s3_bucket_public_access_block` ausente o desactivado, falta de cifrado en reposo (SSE-KMS/AES256) e instancias Amazon RDS con `publicly_accessible = true` o `storage_encrypted = false`.
3. **Redes abiertas y falta de trazabilidad (`CIS 3.x` / `CIS 5.x`)**: `aws_security_group` permitiendo tráfico desde `0.0.0.0/0` o `::/0` hacia puertos administrativos o de bases de datos (`22` SSH, `3389` RDP, `5432` PostgreSQL, `3306` MySQL, `6379` Redis), y ausencia o configuración incompleta de `aws_cloudtrail` sin validación de integridad de logs.

Este proyecto implementa validación **Shift-Left**: analiza políticas JSON y archivos Terraform localmente y en CI/CD **sin requerir credenciales ni conexión a cuentas AWS reales**.

---

## Arquitectura del Pipeline DevSecOps

```mermaid
flowchart LR
    A["Políticas IAM (.json) y Terraform (.tf)"] --> B["Módulo 1: IAM Policy Auditor"]
    A --> C["Módulo 2: Terraform IaC Scanner"]

    B --> D["Motor de Postura CIS AWS v3.0 (0-100 / A-F)"]
    C --> D

    D --> E["3 Gráficos PNG (docs/img/)"]
    D --> F["Reporte HTML Modo Oscuro (XSS-Escaped)"]
    D --> G["Resumen JSON (reports/resumen_aws_cis.json)"]
    D --> H{"CI Gate (--fail-on-critical)"}
    H -- "CRITICAL > 0" --> I["Exit Code 1 (Bloquea Merge/Deploy)"]
    H -- "CRITICAL = 0" --> J["Exit Code 0 (Aprobado)"]
```

---

## Módulos y Controles CIS AWS v3.0

| Módulo | Archivo | Controles CIS AWS v3.0 Evaluados | Severidad |
| :--- | :--- | :--- | :--- |
| **1. IAM Policy Auditor** | `src/iam_auditor.py` | `CIS-1.16` (Admin `*:*`), `CIS-PRIVESC` (`iam:PassRole`, `iam:CreatePolicyVersion`, `iam:AttachUserPolicy`, `sts:AssumeRole` en `*` sin `Condition`), `CIS-1.16-SVC` (`iam:*`, `s3:*`, `ec2:*` en `*`), `CIS-EXFIL` (`kms:Decrypt`, `secretsmanager:GetSecretValue` en `*`), `CIS-1.10-MFA` (IAM/Billing sin `aws:MultiFactorAuthPresent`). | `CRITICAL`, `HIGH`, `MEDIUM` |
| **2. Terraform IaC Scanner** | `src/terraform_auditor.py` | Parser HCL en Python puro con conteo de llaves: `CIS-2.1.4` (S3 `public-read` / Public Access Block ausente o `false`), `CIS-2.1.1` (S3 sin SSE), `CIS-5.2` / `CIS-5.3` (Security Groups abiertos a `0.0.0.0/0` o `::/0` en puertos `22/3389/5432/3306/6379`), `CIS-2.3.1` (RDS público o sin cifrar), `CIS-3.1` (CloudTrail ausente o sin validación de integridad). | `CRITICAL`, `HIGH`, `MEDIUM` |
| **3. Reportes y Gráficos** | `src/charts.py`, `src/html_report.py` | Genera 3 gráficos PNG en modo oscuro, reporte JSON estructurado y reporte HTML con escape estricto `html.escape(..., quote=True)` contra XSS. | Reporting seguro |
| **4. CI/CD y SAST** | `.github/workflows/ci.yml` | Ejecuta `pytest` (6 pruebas unitarias) + escaneo SAST con **Bandit** (`bandit -r src main.py -ll`) en Python 3.14. | DevSecOps Gate |

---

## Resultados Reales de la Auditoría (`samples/`)

Al ejecutar `python main.py` sobre el laboratorio sintético incluido (`3` políticas IAM JSON + `2` plantillas Terraform `.tf`), el auditor registró:

- **Puntaje Global de Postura CIS:** `48 / 100` (**Nota F**)
- **Activos Auditados:** `5` (**3 con hallazgos**, **2 hardened con `100/100` Nota A**)
- **Total de Hallazgos:** `20` (**11 CRITICAL**, **5 HIGH**, **4 MEDIUM**, **0 LOW**)
- **Estado CI Gate (`--fail-on-critical`):** `BLOQUEADO` (código de salida `1` por `11` hallazgos críticos)

### Comparativa por Activo (Vulnerable vs. Hardened)

| Archivo Auditado | Módulo | Hallazgos | Críticos | Puntaje (0–100) | Nota | Estado |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `infra_vulnerable.tf` | Terraform IaC Scanner | 10 | 8 | **0** | **F** | Vulnerable (Demo) |
| `ci_deploy_privesc.json` | IAM Policy Auditor | 6 | 2 | **4** | **F** | Vulnerable (Demo) |
| `dev_admin_vulnerable.json` | IAM Policy Auditor | 4 | 1 | **37** | **F** | Vulnerable (Demo) |
| `lambda_least_privilege_ok.json` | IAM Policy Auditor | 0 | 0 | **100** | **A** | **Hardened (Referencia)** |
| `infra_hardened.tf` | Terraform IaC Scanner | 0 | 0 | **100** | **A** | **Hardened (Referencia)** |

### Detalle de Controles CIS AWS v3.0 Detectados

| Control CIS | Sección CIS | Severidad | Conteo | Evidencia Sintética Detectada |
| :--- | :--- | :---: | :---: | :--- |
| `CIS-1.16` | 1. IAM | `CRITICAL` | 1 | `Action: "*"` sobre `Resource: "*"` en `dev_admin_vulnerable.json` |
| `CIS-PRIVESC` | 1. IAM | `CRITICAL` | 2 | `iam:PassRole`, `iam:CreatePolicyVersion`, `iam:AttachUserPolicy` y `sts:AssumeRole` en `*` sin `Condition` |
| `CIS-2.1.4` | 2. Storage & DB | `CRITICAL` | 2 | Bucket S3 con `acl = "public-read"` y 4 flags de `aws_s3_bucket_public_access_block` en `false` |
| `CIS-2.3.1` | 2. Storage & DB | `CRITICAL` | 2 | Instancia RDS con `publicly_accessible = true` y `storage_encrypted = false` |
| `CIS-5.2` | 5. Networking | `CRITICAL` | 2 | Security Group con `0.0.0.0/0` hacia puertos `22/SSH` y `5432/PostgreSQL` |
| `CIS-5.3` | 5. Networking | `CRITICAL` | 2 | Security Group con `0.0.0.0/0` en `3389/RDP` e IPv6 `::/0` en `6379/Redis` |
| `CIS-1.16-SVC` | 1. IAM | `HIGH` | 2 | Comodines de servicio `s3:*`, `ec2:*` e `iam:*` sobre `Resource: "*"` |
| `CIS-EXFIL` | 1. IAM | `HIGH` | 2 | `kms:Decrypt` y `secretsmanager:GetSecretValue` sobre `Resource: "*"` |
| `CIS-2.1.1` | 2. Storage & DB | `HIGH` | 1 | Bucket S3 sin `aws_s3_bucket_server_side_encryption_configuration` |
| `CIS-1.10-MFA` | 1. IAM | `MEDIUM` | 3 | Acciones administrativas IAM permitidas sin `aws:MultiFactorAuthPresent = true` |
| `CIS-3.1` | 3. Logging | `MEDIUM` | 1 | `aws_cloudtrail` con `enable_log_file_validation = false` |

---

## Visualizaciones Generadas

### 1. Distribución de Hallazgos por Severidad
![Distribución de hallazgos por severidad](docs/img/01_hallazgos_por_severidad.png)

### 2. Mapeo de Hallazgos por Control CIS AWS v3.0
![Mapeo de controles CIS AWS v3.0](docs/img/02_controles_cis_aws.png)

### 3. Postura de Seguridad: Activos Vulnerables vs. Hardened
![Comparativa de postura vulnerable vs hardened](docs/img/03_postura_vulnerable_vs_hardened.png)

---

## Cómo Ejecutar

### 1. Instalar dependencias

El motor de auditoría usa exclusivamente la biblioteca estándar de Python (`json`, `re`, `html`, `pathlib`, `dataclasses`, `argparse`) y solo depende de `matplotlib` y `pytest`:

```bash
pip install -r requirements.txt
```

### 2. Ejecutar la auditoría completa sobre `samples/`

```bash
python main.py
```

Artefactos generados:
- Reporte HTML en modo oscuro (anti-XSS): `output/reporte_aws_cis.html`
- Resumen estructurado JSON: `reports/resumen_aws_cis.json`
- Gráficos PNG ejecutivos: `docs/img/01_hallazgos_por_severidad.png`, `02_controles_cis_aws.png`, `03_postura_vulnerable_vs_hardened.png`

### 3. Usar en CI/CD con directorios personalizados y CI Gate

```bash
python main.py \
  --iam-dir ruta/a/tus/politicas_iam \
  --tf-dir ruta/a/tu/terraform \
  --fail-on-critical
```

> Si existe al menos un hallazgo `CRITICAL`, `--fail-on-critical` retorna código de salida `1` para detener automáticamente el pipeline de integración continua. Puedes añadir `--no-charts` si solo necesitas la evaluación rápida y el JSON/HTML.

### 4. Ejecutar pruebas unitarias y análisis SAST

```bash
python -m pytest -v
bandit -r src main.py -ll
```

---

## Estructura del Proyecto

```text
auditor-seguridad-aws-iam/
├── .github/
│   ├── dependabot.yml
│   └── workflows/ci.yml          # Pytest + Bandit SAST en Python 3.14
├── docs/img/                     # 3 gráficos PNG en modo oscuro
├── output/                       # Reporte HTML generado (ignorado en git)
├── reports/
│   └── resumen_aws_cis.json      # Resumen estructurado de la auditoría
├── samples/
│   ├── iam_policies/             # 3 políticas IAM sintéticas (2 vulnerables + 1 hardened)
│   └── terraform/                # 2 archivos Terraform sintéticos (vulnerable + hardened)
├── src/
│   ├── models.py                 # Modelos Finding/AssetScore y motor de puntaje A-F
│   ├── iam_auditor.py            # Módulo 1: Auditor JSON de políticas AWS IAM
│   ├── terraform_auditor.py      # Módulo 2: Parser HCL puro y escáner Terraform
│   ├── charts.py                 # Generación headless de los 3 gráficos PNG
│   └── html_report.py            # Reporte HTML oscuro con escape estricto anti-XSS
├── tests/
│   └── test_auditor.py           # 6 pruebas unitarias con pytest
├── main.py                       # CLI principal y CI Gate (--fail-on-critical)
├── GUIA_APRENDIZAJE.md           # Guía de estudio conectada a AWS Academy + 9 Q&As
├── requirements.txt
└── LICENSE
```

---

## Aviso Ético y Alcance Offline

Todos los archivos dentro de `samples/` representan infraestructura y políticas **100% sintéticas y ficticias** (cuenta ilustrativa `111122223333`, sin claves de acceso reales ni secretos embebidos). Esta herramienta realiza análisis estático **exclusivamente sobre archivos locales** con fines defensivos, educativos y de aseguramiento DevSecOps.

---

**Autor:** Orlando Mo Chen — Estudiante de Ingeniería de Sistemas (Universidad de Cartagena) · AWS Academy Graduate – Cloud Foundations (2024) & Cloud Developing (2026) · Licencia MIT (2026).
