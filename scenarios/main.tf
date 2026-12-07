resource "aws_s3_bucket" "kyc_lake" {
  bucket = "stark-kyc-lake-prod"
}

resource "aws_security_group" "payments_rds" {
  name        = "payments-rds-sg"
  description = "Approved Terraform baseline for RDS PostgreSQL"

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }
}
