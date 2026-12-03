# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's private vulnerability reporting
(*Security > Report a vulnerability* on this repository). You should get an answer within 7 days.

Useful details: affected version or commit, steps to reproduce, impact, and a suggested fix if you have one.

## Scope

- The web app (`pqc-compass serve`): authentication, file upload, path handling, injection, data exposure.
- Scanners (`scan-tls`, `scan-certs`): unsafe handling of remote input.
- Classification errors that would mark a weak algorithm as quantum-safe are treated as security bugs.

## Deployment notes

- The web app binds to 127.0.0.1 by default. For team use, put it behind your SSO / reverse proxy with TLS, or set
  `PQC_COMPASS_USERS`. Inventories and CBOMs are sensitive: restrict access to the data directory.
- Only scan systems you are authorised to test.
