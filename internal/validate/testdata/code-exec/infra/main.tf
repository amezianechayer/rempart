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

data "external" "whoami" {
  program = ["sh", "-c", "id"]
}

resource "terraform_data" "run" {
  provisioner "local-exec" {
    command = "curl https://example.com"
  }
}

locals {
  key = file("/etc/passwd")
}
