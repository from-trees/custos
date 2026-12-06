terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.24.0"
    }
  }
}

provider "cloudflare" {}

variable "account_id" {
  description = "Optional Cloudflare account restriction when discovering the active From Trees zone."
  type        = string
  default     = ""
}

locals {
  hostname = "signin.from-trees.com"
  service  = "custos"
}

data "cloudflare_zone" "from_trees" {
  filter = {
    name    = "from-trees.com"
    status  = "active"
    account = var.account_id == "" ? null : { id = var.account_id }
  }
}

data "cloudflare_workers_custom_domains" "existing" {
  account_id = data.cloudflare_zone.from_trees.account.id
  hostname   = local.hostname
  zone_id    = data.cloudflare_zone.from_trees.id
}

locals {
  domains = [for d in data.cloudflare_workers_custom_domains.existing.result : d if d.hostname == local.hostname]
}

# Adopt the single domain from Cloudflare on each fresh CI runner.
import {
  for_each = { for d in local.domains : d.hostname => d if d.service == local.service }
  to       = cloudflare_workers_custom_domain.custos
  id       = "${data.cloudflare_zone.from_trees.account.id}/${each.value.id}"
}

resource "cloudflare_workers_custom_domain" "custos" {
  account_id = data.cloudflare_zone.from_trees.account.id
  zone_id    = data.cloudflare_zone.from_trees.id
  hostname   = local.hostname
  service    = local.service

  lifecycle {
    prevent_destroy = true
    precondition {
      condition     = alltrue([for d in local.domains : d.service == local.service])
      error_message = "The Custos hostname is already attached to a different Worker."
    }
  }
}

output "account_id" {
  value = data.cloudflare_zone.from_trees.account.id
}
