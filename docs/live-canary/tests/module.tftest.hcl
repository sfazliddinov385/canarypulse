mock_provider "aws" {}
variables {
  monitored_account_id = "000000000000"
  pgp_public_key       = "fixture-public-key"
}

run "registered_key" {
  command = apply
  assert {
    condition     = aws_iam_access_key.canary.user == aws_iam_user.canary.name && output.inventory.canary_ids == [aws_iam_access_key.canary.id]
    error_message = "The inventory must identify the decoy user's provisioned key."
  }
  assert {
    condition     = aws_iam_access_key.canary.pgp_key == var.pgp_public_key
    error_message = "Key material must be encrypted to the custodian."
  }
}
