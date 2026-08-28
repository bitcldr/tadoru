# Phase 14: Authentication and Authorization

## Goal

Multi-user management with fine-grained permissions, two-factor login, and single
sign-on.

## Exit criteria

- A restricted user can modify only the zones they are granted.
- TOTP (Time-based One-Time Password) 2FA enrollment and login work.
- OIDC (OpenID Connect) login works against a real provider (for example Authentik or
  Keycloak in the homelab).
- Every config change appears in the audit log with who/what/when.

## Features

1. `01-rbac.md` - users, groups, section permissions (view/modify/delete), and
   per-object permissions (user X can modify zone Y) - a finding of the audit of the reference server.
2. `02-sessions-and-tokens.md` - session management API, token listing/revocation,
   token hashing at rest.
3. `03-totp.md` - TOTP 2FA: enrollment, verification, recovery codes.
4. `04-oidc.md` - OIDC SSO: authorization code flow, JIT (just-in-time) user
   provisioning, group mapping.
5. `05-audit-log.md` - append-only audit of every command (the command log from phase
   03 makes this nearly free), retention, query API.
6. `06-secrets-plan.md` - storage and rotation for: password hashes (argon2), token
   hashes, TOTP seeds, TSIG keys, ACME account keys, cluster identity keys, OIDC
   client secrets (review finding 15).

## Key design notes

- Authorization decisions attach to commands, so the audit log and RBAC share one
  enforcement point.
- Cluster-scope: users, groups, permissions replicate; sessions are node-local.
