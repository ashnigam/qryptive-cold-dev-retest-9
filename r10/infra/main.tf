# Retest 10 fixture: cloud keys and TLS policies, weak and strong.
variable "listener_policy" {
  type    = string
  default = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}

resource "aws_kms_key" "statement_signing" {
  description              = "Statement signing"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "RSA_2048"
}

resource "aws_kms_key" "receipt_signing" {
  description              = "Receipt signing"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P256"
}

resource "aws_kms_key" "pq_signing" {
  description              = "Post-quantum signing"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ML_DSA_65"
}

resource "aws_kms_key" "data" {
  description              = "Data encryption"
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
  enable_key_rotation      = true
}

resource "tls_private_key" "bastion" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_private_key" "bastion_modern" {
  algorithm = "ED25519"
}

resource "tls_private_key" "bastion_curve" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}

resource "aws_lb_listener" "old" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-west-1:111122223333:loadbalancer/app/r10/1"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-2016-08"
  certificate_arn   = "arn:aws:acm:eu-west-1:111122223333:certificate/r10-old"
}

resource "aws_lb_listener" "tls10" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-west-1:111122223333:loadbalancer/app/r10/2"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS-1-0-2015-04"
  certificate_arn   = "arn:aws:acm:eu-west-1:111122223333:certificate/r10-tls10"
}

resource "aws_lb_listener" "modern" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-west-1:111122223333:loadbalancer/app/r10/3"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = "arn:aws:acm:eu-west-1:111122223333:certificate/r10-modern"
}

resource "aws_lb_listener" "post_quantum" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-west-1:111122223333:loadbalancer/app/r10/4"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
  certificate_arn   = "arn:aws:acm:eu-west-1:111122223333:certificate/r10-pq"
}

resource "aws_lb_listener" "post_quantum_tls13" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-west-1:111122223333:loadbalancer/app/r10/5"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"
  certificate_arn   = "arn:aws:acm:eu-west-1:111122223333:certificate/r10-pq13"
}

resource "aws_lb_listener" "from_variable" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-west-1:111122223333:loadbalancer/app/r10/6"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = var.listener_policy
  certificate_arn   = "arn:aws:acm:eu-west-1:111122223333:certificate/r10-var"
}

resource "aws_cloudfront_distribution" "old_edge" {
  enabled = true
  viewer_certificate {
    acm_certificate_arn      = "arn:aws:acm:us-east-1:111122223333:certificate/r10-edge"
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1"
  }
}

resource "aws_cloudfront_distribution" "modern_edge" {
  enabled = true
  viewer_certificate {
    acm_certificate_arn      = "arn:aws:acm:us-east-1:111122223333:certificate/r10-edge2"
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}

resource "azurerm_key_vault_key" "statement_signing" {
  name         = "statement-signing"
  key_vault_id = "/subscriptions/r10/resourceGroups/ledger/providers/Microsoft.KeyVault/vaults/r10-ledger"
  key_type     = "RSA"
  key_size     = 2048
  key_opts     = ["sign", "verify"]
}

resource "azurerm_key_vault_key" "receipt_signing" {
  name         = "receipt-signing"
  key_vault_id = "/subscriptions/r10/resourceGroups/ledger/providers/Microsoft.KeyVault/vaults/r10-ledger"
  key_type     = "EC"
  curve        = "P-256"
  key_opts     = ["sign", "verify"]
}

resource "azurerm_storage_account" "old" {
  name                     = "r10ledgerold"
  resource_group_name      = "ledger"
  location                 = "westeurope"
  account_tier             = "Standard"
  account_replication_type = "LRS"
  min_tls_version          = "TLS1_0"
}

resource "azurerm_storage_account" "modern" {
  name                     = "r10ledgernew"
  resource_group_name      = "ledger"
  location                 = "westeurope"
  account_tier             = "Standard"
  account_replication_type = "LRS"
  min_tls_version          = "TLS1_2"
}

resource "azurerm_application_gateway" "edge" {
  name                = "r10-edge"
  resource_group_name = "ledger"
  location            = "westeurope"
  ssl_policy {
    policy_type = "Predefined"
    policy_name = "AppGwSslPolicy20150501"
  }
}

resource "azurerm_application_gateway" "edge_modern" {
  name                = "r10-edge-modern"
  resource_group_name = "ledger"
  location            = "westeurope"
  ssl_policy {
    policy_type = "Predefined"
    policy_name = "AppGwSslPolicy20220101S"
  }
}

resource "google_kms_crypto_key" "statement_signing" {
  name     = "statements"
  key_ring = "projects/r10/locations/europe/keyRings/ledger"
  purpose  = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "RSA_SIGN_PKCS1_2048_SHA256"
  }
}

resource "google_kms_crypto_key" "receipt_signing" {
  name     = "receipts"
  key_ring = "projects/r10/locations/europe/keyRings/ledger"
  purpose  = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "EC_SIGN_P256_SHA256"
  }
}

resource "google_kms_crypto_key" "pq_signing" {
  name     = "pq-statements"
  key_ring = "projects/r10/locations/europe/keyRings/ledger"
  purpose  = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "PQ_SIGN_ML_DSA_65"
  }
}

resource "google_kms_crypto_key" "data" {
  name     = "data"
  key_ring = "projects/r10/locations/europe/keyRings/ledger"
  purpose  = "ENCRYPT_DECRYPT"
  version_template {
    algorithm = "GOOGLE_SYMMETRIC_ENCRYPTION"
  }
}

resource "google_compute_ssl_policy" "old" {
  name            = "r10-old"
  profile         = "COMPATIBLE"
  min_tls_version = "TLS_1_0"
}

resource "google_compute_ssl_policy" "modern" {
  name            = "r10-modern"
  profile         = "RESTRICTED"
  min_tls_version = "TLS_1_2"
}

resource "vault_transit_secret_backend_key" "ledger_rsa" {
  backend = "transit"
  name    = "ledger-rsa"
  type    = "rsa-2048"
}

resource "vault_transit_secret_backend_key" "ledger_ed" {
  backend = "transit"
  name    = "ledger-ed"
  type    = "ed25519"
}

resource "vault_transit_secret_backend_key" "ledger_aes" {
  backend = "transit"
  name    = "ledger-aes"
  type    = "aes256-gcm96"
}

resource "aws_s3_bucket" "statements" {
  bucket = "r10-ledger-statements"
  tags = {
    key_owner   = "ledger-team"
    secret_tier = "internal"
  }
}

resource "aws_db_instance" "ledger" {
  identifier        = "r10-ledger"
  engine            = "postgres"
  instance_class    = "db.t4g.micro"
  allocated_storage = 20
  storage_encrypted = true
}
