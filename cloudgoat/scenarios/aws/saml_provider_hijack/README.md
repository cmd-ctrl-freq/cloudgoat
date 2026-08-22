# Scenario: saml_provider_hijack

**Size:** Small

**Difficulty:** Medium *(tentative — flag for review; the manual assertion-signing step pushes this above the usual "Small" scenarios)*

**Command:** `./cloudgoat.py create saml_provider_hijack`

## Scenario Resources

- 2 IAM Users
- 1 IAM Role
- 1 IAM SAML Identity Provider
- 1 Secret

## Scenario Start(s)

1. IAM User "priya" Access Key and Secret Key

## Scenario Goal(s)

Retrieve the flag from AWS Secrets Manager.

## Summary

You start as Priya, an IT user whose job is to periodically rotate the signing certificate for the company's corporate SSO identity provider (`iam:UpdateSAMLProvider`). A separate IAM role trusts that identity provider so that anyone authenticating through corporate SSO can federate into AWS with elevated access. Your task is to realize that "rotating the certificate" and "controlling who that identity provider can authenticate as" are the same permission, swap in a certificate you control, forge a SAML assertion for yourself, and use it to assume the privileged role — no prior `sts:AssumeRole*` permission required.

## Exploitation Route

1. Configure the AWS CLI with Priya's credentials.
2. Enumerate Priya's own IAM policy to confirm the exact permissions available.
3. Use `iam:ListSAMLProviders` / `iam:GetSAMLProvider` to find the corporate identity provider Priya is allowed to update.
4. Use `iam:ListRoles` / `iam:GetRole` to find the role whose trust policy federates with that provider, and note its ARN and the `SAML:aud` condition it requires.
5. Generate your own key pair and self-signed certificate, build replacement SAML metadata around your certificate, and push it with `iam:UpdateSAMLProvider`.
6. Forge and sign a SAML assertion claiming the target role, using the private key behind the certificate you just pushed.
7. Call `sts:AssumeRoleWithSAML` with the forged assertion — this call authenticates via the assertion itself, so no IAM credentials are required for it.
8. Use the resulting temporary credentials to read the flag from Secrets Manager.

A detailed cheat sheet & walkthrough for this route is available [here](./cheat_sheet.md).

## Mitigations

- Treat `iam:UpdateSAMLProvider` (and `iam:CreateSAMLProvider`) as a highly privileged action equivalent to granting whatever access every role trusting that provider allows — restrict it to a dedicated identity-management role, not general IT/helpdesk staff.
- Scope IAM SAML/OIDC federation roles' trust policies as tightly as possible (e.g. `SAML:sub`/attribute-based conditions in addition to `SAML:aud`), rather than trusting the provider ARN alone.
- Alert on `UpdateSAMLProvider` / `CreateSAMLProvider` CloudTrail events, and correlate them with subsequent `AssumeRoleWithSAML` calls.
- Rotate identity provider certificates through a change-controlled, auditable process rather than by direct IAM API access.
