// The forms that ask the user for the password again, each with its file, the route that it sends to, and
// its name in the walk of code.test.tsx. A new form goes in here, and the walk then needs its steps.

// Each route of the contract whose body takes a proof.
export const PROOF_ROUTES = [
  "POST /api/account-groups",
  "PATCH /api/account-groups/{group}",
  "PUT /api/account-groups/{group}/members/{account}",
  "POST /api/accounts",
  "PATCH /api/accounts/{account}",
  "PUT /api/accounts/{account}/password",
  "POST /api/accounts/{account}/recovery-codes",
  "POST /api/accounts/{account}/tokens",
  "POST /api/accounts/{account}/totp",
  "DELETE /api/accounts/{account}/totp",
  "POST /api/tokens",
] as const

export type ProofRoute = (typeof PROOF_ROUTES)[number]

export const PROOF_FORMS = [
  { name: "a new token", file: "features/accounts/new-token.tsx", route: "POST /api/tokens" },
  {
    name: "a token of another account",
    file: "features/accounts/new-token.tsx",
    route: "POST /api/accounts/{account}/tokens",
  },
  { name: "a new account", file: "features/accounts/new-form.tsx", route: "POST /api/accounts" },
  {
    name: "an account that becomes an administrator",
    file: "features/accounts/edit-form.tsx",
    route: "PATCH /api/accounts/{account}",
  },
  {
    name: "an administrator that is turned on",
    file: "features/accounts/switch.tsx",
    route: "PATCH /api/accounts/{account}",
  },
  {
    name: "the password of another account",
    file: "features/accounts/password-form.tsx",
    route: "PUT /api/accounts/{account}/password",
  },
  {
    name: "the second factor of another account",
    file: "features/accounts/remove-factor.tsx",
    route: "DELETE /api/accounts/{account}/totp",
  },
  {
    name: "a new group of administrators",
    file: "features/accounts/group-form.tsx",
    route: "POST /api/account-groups",
  },
  {
    name: "a group that becomes one of administrators",
    file: "features/accounts/group-form.tsx",
    route: "PATCH /api/account-groups/{group}",
  },
  {
    name: "a new member of a group of administrators",
    file: "features/accounts/member-form.tsx",
    route: "PUT /api/account-groups/{group}/members/{account}",
  },
  {
    name: "a second factor that is turned on",
    file: "features/accounts/factor-steps.tsx",
    route: "POST /api/accounts/{account}/totp",
  },
  {
    name: "new recovery codes",
    file: "features/accounts/renew-codes.tsx",
    route: "POST /api/accounts/{account}/recovery-codes",
  },
  {
    name: "the own second factor that is turned off",
    file: "features/accounts/turn-factor-off.tsx",
    route: "DELETE /api/accounts/{account}/totp",
  },
] as const satisfies readonly { name: string; file: string; route: ProofRoute }[]

export type ProofForm = (typeof PROOF_FORMS)[number]["name"]
