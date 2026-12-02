terraform {
  required_version = "1.13.2"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.72.0"
    }
  }
}

provider "aws" {
  region                      = "eu-west-3"
  skip_credentials_validation = var.rempart_offline_plan
  skip_requesting_account_id  = var.rempart_offline_plan
  skip_metadata_api_check     = var.rempart_offline_plan
  skip_region_validation      = var.rempart_offline_plan
  default_tags {
    tags = { owner = "team-a" }
  }
}

variable "rempart_offline_plan" {
  type    = bool
  default = false
}

resource "aws_kms_key" "k" {
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "Root"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::111122223333:root" }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })
}
