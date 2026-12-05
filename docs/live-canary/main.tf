terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "monitored_account_id" {
  type = string
}

provider "aws" {
  allowed_account_ids = [var.monitored_account_id]
}

resource "aws_iam_user" "canary" {
  name = "canarypulse-decoy"
}

resource "aws_iam_user_policy" "deny" {
  user   = aws_iam_user.canary.name
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Deny", Action = "*", Resource = "*" }] })
}

output "registered_user_arn" {
  value = aws_iam_user.canary.arn
}
