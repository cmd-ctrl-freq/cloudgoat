# Simulates the AWS account's existing corporate SSO identity provider: a
# self-signed cert/key pair standing in for the real external IdP's signing
# certificate, and the AWS-side SAML provider resource that trusts it.
#
# In a real environment this would be Okta, Entra ID, ADFS, etc. CloudGoat has
# no relationship with the private key generated here after apply -- it only
# exists to produce valid-looking initial metadata. The scenario's premise is
# that Priya is trusted to rotate this certificate periodically.
resource "tls_private_key" "corp_idp" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "corp_idp" {
  private_key_pem = tls_private_key.corp_idp.private_key_pem

  subject {
    common_name  = "corp-idp.cloudgoat.internal"
    organization = "CloudGoat Corp"
  }

  validity_period_hours = 8760

  allowed_uses = [
    "key_encipherment",
    "digital_signature",
    "cert_signing",
  ]
}

locals {
  corp_idp_entity_id = "https://corp-idp.cloudgoat.internal/metadata"
  corp_idp_sso_url   = "https://corp-idp.cloudgoat.internal/sso"

  # SAML metadata expects the bare base64-encoded DER certificate (no PEM
  # header/footer/newlines). PEM's body *is* that base64, so stripping the
  # armor is enough -- no ASN.1/DER decoding required.
  corp_idp_cert_b64 = replace(
    replace(
      replace(tls_self_signed_cert.corp_idp.cert_pem, "-----BEGIN CERTIFICATE-----", ""),
      "-----END CERTIFICATE-----", ""
    ),
    "\n", ""
  )
}

resource "aws_iam_saml_provider" "corp_idp" {
  name = "cg_corp_idp_${var.cgid}"

  saml_metadata_document = templatefile("${path.module}/templates/saml-metadata.xml.tpl", {
    entity_id   = local.corp_idp_entity_id
    sso_url     = local.corp_idp_sso_url
    certificate = local.corp_idp_cert_b64
  })
}

# The scenario's goal role: anyone who authenticates via the corp IdP (i.e.
# anyone who controls the private key behind whatever certificate the SAML
# provider currently trusts) with an assertion asserting this audience can
# assume it.
resource "aws_iam_role" "secretsmanager_role" {
  name = "cg_secretsmanager_${var.scenario-name}_${var.cgid}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Federated = aws_iam_saml_provider.corp_idp.arn
        }
        Action = "sts:AssumeRoleWithSAML"
        Condition = {
          StringEquals = {
            "SAML:aud" = "https://signin.aws.amazon.com/saml"
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "secretsmanager_role_policy" {
  name = "SecretsManagerReadOnly"
  role = aws_iam_role.secretsmanager_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadPrimarySecret"
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = aws_secretsmanager_secret.primary_secret.arn
      }
    ]
  })
}
