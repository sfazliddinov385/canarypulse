# Canary modes

The default sensor binds a random port on 127.0.0.1. The MCP subset offers three argument-free demo tools. Clock and service status are ordinary traffic. The registered sample-identity tool emits a canary event. The pinned AWS and gateway paths recognize a registered identifier from the request and return a denial. Fake local identifiers produce evidence only when a request reaches this sensor. The local sensor records identifier presentation, without verifying an AWS signature.

## Optional monitored AWS account

The module in live-canary/ provisions a new standalone IAM user and access key in the specified account. It attaches no identity policies or groups. Use a dedicated account with CloudTrail management-event collection and verify that resource policies confer no unintended access. Provide the account ID and a custodian's base64-encoded public PGP key. The provider encrypts the secret to that key. [AWS provider reference](https://registry.terraform.io/providers/hashicorp/aws/5.100.0/docs/resources/iam_access_key)

From the module directory, `terraform init`, `terraform plan` and `terraform apply` are the opt-in live deployment. Export `terraform output -json inventory` to a local inventory JSON file. Feed CloudTrail records to `canarypulse detect trail.json --inventory inventory.json`. Inspect the event ID after an authorized read-only test. Deactivate and remove the test key when retiring it. Logging depends on the service, account and event category. A recognizable canary account can reduce uptake because its identity may be inferred from an access-key ID. A locally fabricated key only produces a local signal at the configured endpoint.

The local acceptance test uses Terraform's mock AWS provider. It exercises provisioning and inventory wiring without creating AWS resources. The local demonstration uses both endpoint-pinned bait and the MCP tool. No external account is required for either mode.

The tarpit has two delay slots, four holds per minute for the loopback source and a one-second duration cap per call. Server-side timing, request counts and a no-delay control are available from the demo. Legitimate scanners may trigger a registered identifier. Keep their evidence and lower severity using trusted allow-list or change context.
