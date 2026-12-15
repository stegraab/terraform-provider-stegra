---
page_title: "stegra_mac_address Resource - terraform-provider-stegra"
description: |-
  Generates and retains a locally administered unicast MAC address.
---

# stegra_mac_address (Resource)

Generates a random locally administered unicast MAC address and stores it in Terraform state. Replacing a resource that consumes the address does not regenerate it. Replacing the generator itself or losing its state generates a new address unless the original address is imported. This resource does not allocate from a pool or check for collisions. It makes no API calls and does not require machine enrollment configuration.

```terraform
resource "stegra_mac_address" "vm" {}
```

## Read-only attributes

- `address` — The MAC address in lowercase, colon-separated notation.

## Import

To adopt an existing 48-bit unicast MAC address rather than generating a new one, import it before applying changes to its consumers:

```shell
terraform import stegra_mac_address.vm 00:11:22:33:44:55
```
