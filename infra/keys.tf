resource "aws_kms_key" "signer" {
  customer_master_key_spec = "RSA_2048"
  key_usage = "SIGN_VERIFY"
}
resource "azurerm_key_vault_key" "seal" {
  name = "cargo-seal"
  key_vault_id = var.vault_id
  key_type = "RSA"
  key_size = 2048
  key_opts = ["sign", "verify"]
}
resource "google_kms_crypto_key" "seal" {
  name = "seal"
  key_ring = var.ring
  purpose = "ASYMMETRIC_SIGN"
  version_template { algorithm = "EC_SIGN_P256_SHA256" }
}
resource "vault_transit_secret_backend_key" "relay" {
  backend = "transit"
  name = "relay"
  type = "aes256-gcm96"
}
resource "aws_kms_key" "pq" {
  customer_master_key_spec = "ML_DSA_65"
  key_usage = "SIGN_VERIFY"
}
