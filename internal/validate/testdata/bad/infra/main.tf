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
}

variable "rempart_offline_plan" {
  type    = bool
  default = false
}

# Admitted by the static gate, refused by the scanners and the iac pack: a
# key without rotation, a database port open to the whole Internet, no owner
# tag.
resource "aws_kms_key" "k" {
  enable_key_rotation = false
}

resource "aws_security_group" "db" {
  name = "db"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
