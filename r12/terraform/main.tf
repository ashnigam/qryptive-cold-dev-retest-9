resource "aws_kms_key" "signing" {
  description              = "r12 signing key"
  customer_master_key_spec = "RSA_2048"
  key_usage                = "SIGN_VERIFY"
}
resource "aws_kms_key" "legacy" {
  description              = "r12 old"
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
}
resource "aws_lb_listener" "https" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-west-2:111111111111:loadbalancer/app/r12/abc"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS-1-0-2015-04"
  certificate_arn   = "arn:aws:acm:us-west-2:111111111111:certificate/r12"
  default_action {
    type = "fixed-response"
    fixed_response { content_type = "text/plain" status_code = "200" }
  }
}
resource "aws_lb_listener" "modern" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-west-2:111111111111:loadbalancer/app/r12/abc"
  port              = 8443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
  certificate_arn   = "arn:aws:acm:us-west-2:111111111111:certificate/r12"
  default_action {
    type = "fixed-response"
    fixed_response { content_type = "text/plain" status_code = "200" }
  }
}
