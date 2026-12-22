# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.0.x   | ✅        |

## Reporting a vulnerability

Please **do not** open a public issue for security vulnerabilities.

Use GitHub's private vulnerability reporting on this repository
(Security → Report a vulnerability), or contact the maintainer via GitHub:
[@NANDHAKRISHNANNK](https://github.com/NANDHAKRISHNANNK).

Include:
- A description of the issue and its impact
- Steps to reproduce or a proof of concept
- Affected version/commit

## Deployment notes

- `GMI_JWT_SECRET` and `GMI_POLICY_SIGNING_KEY` in `docker-compose.yml` are
  development placeholders. Always override them with strong secrets in
  production.
- Never commit `.env` files or real credentials.
- GMI stores audit receipts append-only via database triggers, but production
  deployments should also restrict direct database access and rotate API keys.
