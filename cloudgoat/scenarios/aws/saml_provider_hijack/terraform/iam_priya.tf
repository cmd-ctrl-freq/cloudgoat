# The scenario's starting foothold: an IT user tasked with periodically
# rotating the corporate identity provider's signing certificate in IAM.
# That single permission is enough to swap the provider's trust anchor for
# one of the attacker's own choosing.
resource "aws_iam_user" "priya" {
  name          = "priya_${var.cgid}"
  force_destroy = true
}

resource "aws_iam_access_key" "priya" {
  user = aws_iam_user.priya.name
}

resource "aws_iam_user_policy" "priya_idp_certificate_rotation" {
  name = "IdPCertificateRotation"
  user = aws_iam_user.priya.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "RotateCorpIdPCertificate"
        Effect = "Allow"
        Action = [
          "iam:GetSAMLProvider",
          "iam:UpdateSAMLProvider"
        ]
        Resource = aws_iam_saml_provider.corp_idp.arn
      },
      {
        Sid    = "DiscoverFederatedRoles"
        Effect = "Allow"
        Action = [
          "iam:ListSAMLProviders",
          "iam:ListRoles",
          "iam:GetRole"
        ]
        Resource = "*"
      },
      {
        Sid    = "SelfEnumeration"
        Effect = "Allow"
        Action = [
          "iam:GetUser",
          "iam:ListUserPolicies",
          "iam:GetUserPolicy",
          "iam:ListAttachedUserPolicies"
        ]
        Resource = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:user/${aws_iam_user.priya.name}"
      }
    ]
  })
}
