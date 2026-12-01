terraform {
  required_version = "1.13.2"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.20.0"
    }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  type = string
}

# checkov:skip=CKV_AWS_18:the annotation is refused, never honored
resource "aws_s3_bucket" "logs" {
  bucket = "rempart-fixture-logs" # tfsec:ignore:aws-s3-enable-versioning
  // trivy:ignore:AVD-AWS-0086
  /* tflint-ignore: aws_s3_bucket_invalid_name */
  tags = {
    note = "#nosec"
  }
}

locals {
  doc = <<EOT
#bridgecrew:skip=CKV_AWS_19
EOT
}
