// The password that a person gives again before a change that outlives the session, such as a new
// token or a new administrator. The body of the change carries it as `proof`. It is the current
// password of the account of the user, never the one of the account that changes. Keep it out of
// every log and every storage.
import type { ClientMeta } from "./gen/core/types.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import type { Problem } from "./problem.ts"

// The setting that the server names in a refusal of the proof.
const PROOF_SETTING = "proof"

// The meta of a call that can carry a proof. A 401 that names the proof is a wrong password, and the
// session goes on. Every other 401 ends the session, as on every route.
export const PROOF_META: ClientMeta = { refusedSetting: PROOF_SETTING }

// The part of a body that holds the proof. An empty field gives none, because the server checks each
// proof that comes, also where the change needs none, and counts a wrong one as a failed login.
export function proofOf(password: string): { proof?: Gen.Proof } {
  return password === "" ? {} : { proof: { password } }
}

// True for a refusal of the proof: it did not come (403), or its password is wrong (401). It shows
// under "Your password". A 403 with no setting refuses an API token, which the console never sends.
export function refusesProof(problem: Problem): boolean {
  return problem.setting === PROOF_SETTING && (problem.status === 401 || problem.status === 403)
}
