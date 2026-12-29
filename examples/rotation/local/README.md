# Local rotation example

This example proves the legacy/stateful integration without calling any Stegra
API. Build the provider and configure a Terraform development override first.

```sh
mkdir -p /tmp/stegra-provider
go build -o /tmp/stegra-provider/terraform-provider-stegra ../../..

cat > /tmp/stegra-provider.tfrc <<'EOF'
provider_installation {
  dev_overrides {
    "stegraab/stegra" = "/tmp/stegra-provider"
  }
  direct {}
}
EOF

TF_CLI_CONFIG_FILE=/tmp/stegra-provider.tfrc terraform init
TF_CLI_CONFIG_FILE=/tmp/stegra-provider.tfrc terraform apply -auto-approve
```

Use a short period to observe alternation:

```sh
TF_CLI_CONFIG_FILE=/tmp/stegra-provider.tfrc terraform apply -auto-approve -var rotation_period=4s
sleep 2
STEGRA_ROTATION_ENABLED=true TF_CLI_CONFIG_FILE=/tmp/stegra-provider.tfrc terraform apply -auto-approve -var rotation_period=4s
```

Only one slot generation and one password fingerprint change during the second
apply. Once the next rotation is due and the overlap has elapsed, repeat the
enabled apply to alternate slots again. No manual acknowledgement is needed.
Use `terraform output rotation` and `terraform output password_fingerprints` to
inspect the result without printing the password. `active_password` is marked
sensitive, but its value is still stored in Terraform state by design.
