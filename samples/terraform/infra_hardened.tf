# Infraestructura Terraform SINTETICA endurecida conforme a CIS AWS Foundations Benchmark v3.0.
# Cuenta ficticia: 111122223333 — Referencia limpia sin hallazgos de seguridad.

resource "aws_s3_bucket" "extractos_cifrados" {
  bucket = "banco-caribe-extractos-privados-prod"

  tags = {
    Environment = "prod-hardened"
    Compliance  = "CIS-AWS-v3.0"
  }
}

resource "aws_s3_bucket_public_access_block" "extractos_cifrados_pab" {
  bucket = aws_s3_bucket.extractos_cifrados.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "extractos_cifrados_sse" {
  bucket = aws_s3_bucket.extractos_cifrados.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = "arn:aws:kms:us-east-1:111122223333:key/00001111-2222-3333-4444-555566667777"
    }
    bucket_key_enabled = true
  }
}

resource "aws_security_group" "core_bancario_privado_sg" {
  name        = "core-bancario-sg-hardened"
  description = "Acceso restringido unicamente a subredes privadas de aplicacion"
  vpc_id      = "vpc-0000111122223333b"

  ingress {
    description = "HTTPS interno desde ALB privado"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.20.1.0/24"]
  }

  ingress {
    description = "PostgreSQL solo desde subred de microservicios"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.20.2.0/24"]
  }

  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }
}

resource "aws_db_instance" "rds_core_hardened" {
  identifier                  = "banco-caribe-rds-hardened"
  engine                      = "postgres"
  engine_version              = "16.3"
  instance_class              = "db.t4g.medium"
  allocated_storage           = 100
  username                    = "dbadmin"
  manage_master_user_password = true

  publicly_accessible = false
  storage_encrypted   = true
  kms_key_id          = "arn:aws:kms:us-east-1:111122223333:key/00001111-2222-3333-4444-555566667777"
  multi_az            = true
}

resource "aws_cloudtrail" "trazabilidad_bancaria" {
  name                          = "banco-caribe-trail-hardened"
  s3_bucket_name                = aws_s3_bucket.extractos_cifrados.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
}
