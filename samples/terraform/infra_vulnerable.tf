# Infraestructura Terraform SINTETICA con malas configuraciones de seguridad (solo uso educativo/offline).
# Cuenta ficticia: 111122223333 — Escenario: Core Bancario sin endurecimiento CIS AWS v3.0.

resource "aws_s3_bucket" "extractos_publicos" {
  bucket = "banco-caribe-extractos-publicos-demo"
  acl    = "public-read"

  tags = {
    Environment = "demo-vulnerable"
    Owner       = "equipo-pagos"
  }
}

resource "aws_s3_bucket_public_access_block" "extractos_publicos_pab" {
  bucket = aws_s3_bucket.extractos_publicos.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_security_group" "core_bancario_sg" {
  name        = "core-bancario-sg-vulnerable"
  description = "Grupo de seguridad sintetico con puertos criticos abiertos a Internet"
  vpc_id      = "vpc-0000111122223333a"

  ingress {
    description = "SSH expuesto globalmente"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "RDP administrativo expuesto globalmente"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "PostgreSQL core bancario expuesto a Internet"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description      = "Redis de sesiones expuesto en IPv6 global"
    from_port        = 6379
    to_port          = 6379
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "rds_core_transacciones" {
  identifier                  = "banco-caribe-rds-vulnerable"
  engine                      = "postgres"
  engine_version              = "16.3"
  instance_class              = "db.t4g.medium"
  allocated_storage           = 100
  username                    = "dbadmin"
  manage_master_user_password = true

  publicly_accessible = true
  storage_encrypted   = false
  skip_final_snapshot = true
}

resource "aws_cloudtrail" "trazabilidad_cuenta" {
  name                          = "banco-caribe-trail-incompleto"
  s3_bucket_name                = aws_s3_bucket.extractos_publicos.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = false
}
