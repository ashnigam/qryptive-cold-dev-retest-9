resource "tls_private_key" "ca" {
  algorithm = "RSA"
  rsa_bits  = 4096
}

resource "tls_private_key" "dev" {
  algorithm = "RSA"
  rsa_bits  = 1024
}
