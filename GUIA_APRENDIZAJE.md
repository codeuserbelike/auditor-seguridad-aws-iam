# Guía de Aprendizaje — Cloud Security, AWS IAM y Seguridad IaC (DevSecOps)

Esta guía conecta los módulos prácticos de **auditor-seguridad-aws-iam** directamente con los fundamentos de **AWS Academy Cloud Foundations (2024)** y **AWS Academy Cloud Developing (2026)**, preparándote para explicar el proyecto con solidez en entrevistas técnicas de **Ciberseguridad Cloud / DevSecOps**.

---

## 1. Principio de Menor Privilegio (*Least Privilege*) y Modelo de Responsabilidad Compartida

En **AWS Academy Cloud Foundations**, el **Modelo de Responsabilidad Compartida** establece una división clara:

- **AWS es responsable de la seguridad *DE* la nube**: seguridad física de centros de datos, hardware, hipervisores y capa global de red.
- **El cliente es responsable de la seguridad *EN* la nube**: políticas IAM, cifrado de datos en S3/RDS, reglas de Security Groups, configuración de CloudTrail y seguridad del código.

El **Principio de Menor Privilegio** exige otorgar únicamente las acciones exactas, sobre los recursos exactos (ARNs específicos) y bajo las condiciones estrictas que una identidad necesita para operar. En el proyecto lo contrastas directamente:

- `samples/iam_policies/dev_admin_vulnerable.json` concede `"Action": "*"` sobre `"Resource": "*"` (`CIS-1.16`, puntaje `37/100`, Nota **F**).
- `samples/iam_policies/lambda_least_privilege_ok.json` acota `s3:GetObject`/`s3:PutObject` a un prefijo específico del bucket, `kms:Decrypt` a una sola clave con `Condition` `kms:ViaService`, y `secretsmanager:GetSecretValue` a un único secreto (puntaje `100/100`, Nota **A**).

---

## 2. Lógica de Evaluación de Políticas en AWS IAM

Un concepto fundamental en **AWS Academy Cloud Developing** es cómo AWS decide si autoriza o bloquea una llamada a la API:

1. **Denegación implícita por defecto (*Implicit Deny*)**: toda solicitud comienza denegada.
2. **Evaluación de `Explicit Deny`**: si *cualquier* política aplicable (Identity-based, Resource-based, SCP de AWS Organizations, Permissions Boundary o Session Policy) contiene un `"Effect": "Deny"` coincidente, la decisión final es **DENY** inmediato y nada puede sobrescribirlo.
3. **Evaluación de `Explicit Allow`**: si no hay `Deny` explícito, debe existir al menos un `"Effect": "Allow"` que cubra la acción, el recurso y satisfaga el bloque `Condition`.
4. **Intersección con guardrails**: cuando existen SCPs o Permissions Boundaries, el permiso efectivo es la **intersección** entre la política de identidad y el límite superior.

Por eso nuestro `src/iam_auditor.py` filtra únicamente los enunciados con `Effect == "Allow"`: un `Deny` explícito restringe privilegios en lugar de ampliarlos.

---

## 3. Escalada de Privilegios en AWS IAM (`CIS-PRIVESC`)

Incluso sin `"Action": "*"`, un atacante que compromete un rol de CI/CD o un usuario desarrollador puede escalar a administrador completo si existen permisos IAM peligrosos sobre `Resource: "*"` sin `Condition`:

| Acción IAM / STS | Cómo ocurre la escalada | Mitigación recomendada |
| :--- | :--- | :--- |
| **`iam:PassRole`** | Combinada con `lambda:CreateFunction` o `ec2:RunInstances`, el atacante lanza un servicio asignándole un rol más privilegiado y ejecuta código con esos permisos. | Restringir `Resource` al ARN exacto del rol permitido y añadir `Condition` `iam:PassedToService`. |
| **`iam:CreatePolicyVersion`** | Crea una nueva versión de una política administrada existente con `"Action": "*"` y la activa con `SetAsDefault: true`. | Prohibir edición de políticas IAM a roles de despliegue; aplicar **Permissions Boundaries**. |
| **`iam:AttachUserPolicy` / `AttachRolePolicy`** | Adjunta directamente `AdministratorAccess` a su propio usuario o rol. | Separar el rol de administración de identidades del pipeline de aplicaciones y exigir revisión/MFA. |
| **`sts:AssumeRole` en `*`** | Permite asumir cualquier rol dentro de la cuenta (o cuentas externas) cuya *Trust Policy* lo confíe. | Acotar `Resource` al ARN exacto del rol destino y exigir `aws:PrincipalOrgID` o `sts:ExternalId`. |

---

## 4. Seguridad IaC *Shift-Left*: Nuestro Auditor vs. Checkov y tfsec/Trivy

En el enfoque tradicional, las malas configuraciones se descubrían **después** del despliegue en producción (cuando un bucket S3 ya había sido indexado públicamente). El enfoque **Shift-Left Security** mueve los controles de seguridad hacia la izquierda del ciclo de vida (editor local y Pull Request):

- **¿Cómo funciona nuestro `src/terraform_auditor.py`?**
  Usa un parser en Python puro que elimina comentarios HCL (`#`, `//`, `/* */`), extrae bloques `resource "<tipo>" "<nombre>" { ... }` por profundidad de llaves balanceadas y cruza relaciones entre recursos (por ejemplo, verifica que cada `aws_s3_bucket` tenga vinculado un `aws_s3_bucket_public_access_block` con sus 4 banderas en `true` y un `aws_s3_bucket_server_side_encryption_configuration`).
- **¿Cómo se relaciona con herramientas de producción?**
  - **Checkov** (Bridgecrew/Prisma Cloud) y **Trivy / tfsec** (Aqua Security) aplican el mismo principio de análisis estático de grafos IaC (Terraform, CloudFormation, Kubernetes), pero con cientos de reglas comunitarias y soporte para módulos remotos y grafos de variables complejos.
  - **AWS IAM Access Analyzer** valida políticas en tiempo de diseño (más de 100 comprobaciones) y detecta accesos externos en cuentas reales.
  - Construir este auditor desde cero demuestra que dominas **la mecánica interna de las reglas CSPM/IaC** y no solo ejecutas una herramienta como caja negra.

---

## 5. Mapeo al CIS AWS Foundations Benchmark v3.0

El estándar **CIS AWS Foundations Benchmark** organiza el endurecimiento de cuentas AWS en dominios auditables:

- **Sección 1 — Identity and Access Management (`CIS-1.10`, `CIS-1.16`)**: MFA obligatorio para acciones críticas, eliminación de privilegios administrativos comodín y control de rutas de escalada.
- **Sección 2 — Storage & Databases (`CIS-2.1.1`, `CIS-2.1.4`, `CIS-2.3.1`)**: bloqueo público en S3 (*Block Public Access*), cifrado en reposo con SSE-KMS/AES256 y bases de datos RDS privadas y cifradas.
- **Sección 3 — Logging (`CIS-3.1`)**: AWS CloudTrail habilitado con validación criptográfica de integridad de archivos (`enable_log_file_validation = true`) mediante cadenas de hashes SHA-256 para evidencia forense.
- **Sección 5 — Networking (`CIS-5.2`, `CIS-5.3`)**: prohibición de reglas `ingress` abiertas globalmente (`0.0.0.0/0` y `::/0`) hacia puertos de administración remota (`22/SSH`, `3389/RDP`) y motores de datos (`5432/PostgreSQL`, `3306/MySQL`, `6379/Redis`). En producción, el acceso administrativo a instancias EC2 se reemplaza por **AWS Systems Manager Session Manager** sin abrir el puerto 22.

---

## 6. SAST con Bandit y Protección Anti-XSS en Reportes

Un auditor de seguridad también debe ser seguro por diseño:

1. **Bandit (SAST para Python)**: integrado en `.github/workflows/ci.yml` (`bandit -r src main.py -ll`) para verificar automáticamente en cada commit que nuestro código no introduzca vulnerabilidades medias/altas como `subprocess(..., shell=True)`, `eval`/`exec`, `pickle`, `yaml.load` inseguro o contraseñas hardcodeadas.
2. **Prevención de XSS en `src/html_report.py`**: si un archivo `.tf` o `.json` auditado contiene un nombre o evidencia manipulada (por ejemplo `<script>alert(1)</script>`), insertarlo sin escapar dentro del reporte HTML ejecutaría JavaScript arbitrario en el navegador del analista (**Stored/Reflected XSS**). Aplicar `html.escape(str(value), quote=True)` a todo campo dinámico neutraliza este vector y se valida de forma automatizada en `tests/test_auditor.py`.

---

## 7. Nueve Preguntas y Respuestas de Entrevista (Cloud Security / DevSecOps)

### 1. ¿Cuál es la diferencia entre CSPM y escaneo estático de IaC?
**Respuesta:** El escaneo IaC actúa **antes del despliegue** (*Shift-Left*), analizando plantillas como Terraform o CloudFormation en el repositorio o pipeline CI/CD para prevenir configuraciones inseguras. Un **CSPM** (*Cloud Security Posture Management*, como AWS Security Hub o Wiz) monitorea **continuamente en ejecución** las cuentas cloud para detectar desvíos (*configuration drift*) o cambios manuales hechos por consola. Ambos se complementan.

### 2. Si un usuario IAM tiene un `Allow` en `s3:*` pero un `Deny` explícito en `s3:DeleteObject`, ¿qué ocurre cuando intenta borrar un objeto?
**Respuesta:** La operación se **deniega**. En el motor de evaluación de AWS IAM, un `Explicit Deny` siempre tiene precedencia absoluta sobre cualquier `Allow`, independientemente de cuántas políticas otorguen permiso.

### 3. ¿Por qué `iam:PassRole` sobre `Resource: "*"` se considera una vulnerabilidad crítica de escalada de privilegios?
**Respuesta:** Porque `iam:PassRole` permite delegar un rol IAM a un servicio de AWS (como Lambda, EC2 o Glue). Si un actor de bajo privilegio puede pasar cualquier rol (`*`) a una función Lambda o instancia EC2 que él controla, puede asignarle un rol administrador y ejecutar código dentro de ese servicio heredando privilegios completos de la cuenta.

### 4. ¿Qué hace exactamente `aws:MultiFactorAuthPresent` en un bloque `Condition` de IAM?
**Respuesta:** Verifica si la sesión temporal de AWS STS fue autenticada utilizando un dispositivo MFA. Al exigir `"Bool": {"aws:MultiFactorAuthPresent": "true"}` en acciones sensibles (gestión IAM, facturación o borrado de backups), se bloquea el uso de credenciales robadas sin segundo factor.

### 5. ¿Por qué no basta con quitar `acl = "public-read"` de un bucket S3 para garantizar que sea privado?
**Respuesta:** Porque un bucket S3 puede quedar expuesto igualmente a través de una **Bucket Policy** permisiva (`Principal: "*"`) o mediante objetos individuales con ACLs públicos. Por eso `CIS-2.1.4` exige habilitar las 4 banderas de **`aws_s3_bucket_public_access_block`** (`block_public_acls`, `block_public_policy`, `ignore_public_acls`, `restrict_public_buckets`), que actúan como salvaguarda a nivel de bucket y cuenta.

### 6. ¿Cómo administrarías servidores EC2 sin abrir jamás el puerto 22 (SSH) ni el 3389 (RDP) a `0.0.0.0/0`?
**Respuesta:** Utilizaría **AWS Systems Manager (SSM) Session Manager**, que establece sesiones administrativas salientes sobre HTTPS (puerto 443) mediante el agente SSM y un rol IAM, eliminando la necesidad de IPs públicas, bastiones SSH abiertos o gestión de llaves privadas PEM, además de registrar todos los comandos en CloudWatch Logs o S3.

### 7. ¿Por qué una base de datos RDS nunca debe tener `publicly_accessible = true` y qué protege `storage_encrypted = true`?
**Respuesta:** `publicly_accessible = true` asigna una IP pública resoluble por DNS y amplía la superficie de ataque frente a escaneos de Internet, fuerza bruta y vulnerabilidades del motor; RDS debe vivir en **subredes privadas** accesible solo desde el Security Group de la capa de aplicación. Por su parte, `storage_encrypted = true` cifra volúmenes, snapshots, réplicas de lectura y backups automáticos con **AWS KMS**, protegiendo los datos en reposo conforme a estándares bancarios y CIS-2.3.1.

### 8. ¿Qué valor aporta `enable_log_file_validation = true` en AWS CloudTrail (`CIS-3.1`)?
**Respuesta:** CloudTrail genera archivos *digest* firmados digitalmente cada hora con hashes SHA-256 de los archivos de log entregados en S3 y enlaza cada *digest* con el anterior. Si un atacante intenta modificar o borrar logs para cubrir sus huellas tras un incidente, la validación criptográfica detecta inmediatamente la ruptura de integridad.

### 9. ¿Cómo integrarías este auditor en un flujo DevSecOps real de un banco o fintech?
**Respuesta:** Lo ejecutaría en dos momentos: (1) como hook local o paso en cada Pull Request de GitHub Actions con `--fail-on-critical`, bloqueando automáticamente merges que introduzcan hallazgos `CRITICAL` (puertos `0.0.0.0/0`, `Action: "*"`, RDS público o S3 sin bloqueo público); y (2) exportando el JSON (`reports/resumen_aws_cis.json`) hacia dashboards de cumplimiento y combinándolo con escáneres complementarios como Checkov/Trivy para cobertura multi-servicio y Bandit/Semgrep para SAST del código de aplicación.
