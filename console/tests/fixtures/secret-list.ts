// The list of GET /api/secrets with its ten entries in the order of the server. Each state of a secret is
// there: set, not set, unreadable, and not known.
import type { ListedEntry } from "../../lib/api/secret-list.ts"

export const LIST_AT = Date.UTC(2026, 11, 28, 12, 0, 0)
const daysAgo = (days: number) => LIST_AT / 1000 - days * 86_400

export const SECRET_LIST: readonly ListedEntry[] = [
  {
    name: "tls_pkcs12_password",
    scope: "node",
    set: true,
    readable: true,
    changed_at: daysAgo(12),
    command: "tadoru secret set tls_pkcs12_password",
  },
  {
    name: "outbound_proxy_password",
    scope: "node",
    set: false,
    readable: true,
    command: "tadoru secret set outbound_proxy_password",
  },
  {
    name: "oidc_client_secret",
    scope: "cluster",
    set: true,
    readable: false,
    reason: "wrong_mode",
    changed_at: daysAgo(3),
    command: "tadoru secret set oidc_client_secret",
  },
  {
    name: "tsig_keys",
    scope: "cluster",
    set: true,
    readable: true,
    changed_at: daysAgo(250),
    command: "tadoru tsig add",
  },
  {
    name: "acme_account_key",
    scope: "node",
    set: true,
    readable: true,
    changed_at: daysAgo(1_100),
    command: "tadoru acme rotate-account-key",
  },
  { name: "acme_certificate_key", scope: "node", set: true, readable: false, reason: "missing" },
  { name: "self_signed_key", scope: "node", set: true, readable: true },
  {
    name: "transfer_identity_key",
    scope: "node",
    set: true,
    readable: true,
    changed_at: daysAgo(1),
    command: "tadoru transfer identity --replace",
  },
  { name: "zone_signing_keys", scope: "cluster", set: true, readable: false, reason: "unfinished" },
  { name: "setup_token", scope: "node", set: false, readable: true },
]
