// The answer of GET /api/sign-in-settings with a provider.
import type { SignInSettings } from "../../lib/api/sign-in-settings.ts"

export const SIGN_IN: SignInSettings = {
  settings: {
    outside_login_days: 14,
    oidc: {
      enabled: true,
      name: "Company login",
      issuer: "https://id.example.net/",
      metadata_url: "",
      client_id: "tadoru",
      client_auth: "post",
      scopes: ["openid", "profile", "groups"],
      groups_claim: "roles",
      sign_up: "off",
    },
  },
  callback: "https://dns1.lan:5343/api/session/oidc/callback",
  client_secret: "ready",
}

// The same with each setting at its default, as a server with no sign-in.toml answers.
export const NO_PROVIDER: SignInSettings = {
  settings: {
    outside_login_days: 30,
    oidc: {
      enabled: false,
      name: "",
      issuer: "",
      metadata_url: "",
      client_id: "",
      client_auth: "basic",
      scopes: ["openid", "profile"],
      groups_claim: "groups",
      sign_up: "mapped",
    },
  },
  callback: null,
  client_secret: "absent",
}
