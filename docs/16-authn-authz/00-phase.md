# Phase 16: Authentication and Authorization

Milestone: [16 Authentication and authorization](https://github.com/bitcldr/tadoru/milestone/14). Its checklist is tracked in [#143](https://github.com/bitcldr/tadoru/issues/143).

## Goal

Multi-user management with fine-grained permissions, two-factor login, and single
sign-on.

## Exit criteria

- [ ] A restricted user can modify only the zones they are granted.
- [ ] TOTP (Time-based One-Time Password) 2FA enrollment and login work.
- [ ] OIDC (OpenID Connect) login works against a real provider (for example Authentik or
      Keycloak in the homelab).
- [ ] Every config change appears in the audit log with who/what/when.
- [ ] An LDAP account logs in against a real directory, and its groups map to local groups.
- [ ] Each route of this phase is in the OpenAPI document, and the console uses it.

## Features

1. `01-rbac.md` - users, groups, section permissions (view/modify/delete), and
   per-object permissions (user X can modify zone Y) - a finding of the audit of the reference server.
   An account is one row in `auth.sqlite`: the name, the role, and what proves the
   identity (ADR-021). Groups and per-object permissions join it there.
2. `02-sessions-and-tokens.md` - session management API, token listing and revocation,
   token verifiers hashed at rest. All of it in `auth.sqlite`, never in a config file
   (ADR-012). An administrator lists
   the sessions of every account, and makes a token for another account (gap E11 of
   `99-reference/admin-portal-gaps.md`).
3. `03-totp.md` - TOTP 2FA: enrollment, verification, recovery codes.
4. `04-oidc.md` - OIDC SSO: authorization code flow, JIT (just-in-time) user
   provisioning, group mapping. It takes the
   configuration that the reference server has: the issuer, the client and its secret, a metadata address and
   the scopes. It also takes a sign-up switch, a sign-up only for the accounts of a mapped group,
   and the map of remote groups.
5. `05-audit-log.md` - append-only audit of every command (the command log from phase
   03 makes this nearly free), retention, query API.
6. `06-secrets-plan.md` - storage and rotation for: password verifiers (argon2), token
   verifiers, TOTP seeds, TSIG keys, ACME account keys, cluster identity keys, OIDC
   client secrets. The rule from ADR-012: secrets live in `auth.sqlite` or mode-0600
   files under the state root, never in configuration. Cluster replication of secrets
   uses explicit secret commands, not ordinary config generations.
7. `07-ldap.md` - a login against an LDAP
   ([Lightweight Directory Access Protocol](https://datatracker.ietf.org/doc/html/rfc4511)) directory. It takes a bind account, a search base, a
   filter for the user and the attribute of its groups. Plain LDAP, StartTLS (TLS after the connection opens)
   and LDAPS (LDAP over TLS from the start). The same
   sign-up switches and group map as OIDC, and 2FA on top of the directory password. Asked for
   on 2026-10-21 (ADR-101). The bind password is a secret, so feature 06 stores it.

## Key design notes

- Authorization decisions attach to commands, so the audit log and RBAC share one
  enforcement point.
- Cluster scope follows ADR-023. Accounts, roles, verifiers, API tokens and TOTP seeds
  are the same on every node. Sessions are node-local, so a failover asks for the
  password again. The groups and the per-object permissions this phase adds are
  cluster-scoped for the reason a role is: one person cannot hold different powers on
  two nodes of one cluster. `auth.sqlite` stays a node-local file, and phase 14 carries
  its content as a snapshot at join and ordered secret commands after that
  (`14-clustering/08-auth-replication.md`).
