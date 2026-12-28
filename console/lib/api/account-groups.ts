// The groups of accounts, with their members and their rights. Each route needs an admin. These are not
// the groups of devices, which clients.toml holds. Tests give their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import {
  addGroupMember,
  createAccountGroup,
  deleteAccountGroup,
  patchAccountGroup,
  readAccountGroups as listAccountGroups,
  removeGroupMember,
  setGroupRights as putGroupRights,
} from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { PROOF_META } from "./proof.ts"

export type AccountGroup = Gen.AccountGroup
export type NewAccountGroup = Gen.NewAccountGroup
export type ChangeAccountGroup = Gen.ChangeAccountGroup
export type GroupRole = Gen.AccountRole
export type NewGroupMember = Gen.NewGroupMember
export type RightsList = Gen.RightsList
export type TaggedRights = Gen.TaggedRights

// By name.
export function readAccountGroups(signal?: AbortSignal, send?: typeof fetch): Promise<Result<AccountGroup[]>> {
  return call(listAccountGroups({ signal, fetch: send }))
}

// The server answers 201 with the new group. The role admin needs the proof of the user (proof.ts).
export function createGroup(group: NewAccountGroup, send?: typeof fetch): Promise<Result<AccountGroup>> {
  return call(createAccountGroup({ body: group, meta: PROOF_META, fetch: send }))
}

// Send only the changed fields. A role that becomes admin needs the proof of the user.
export function changeGroup(
  id: string,
  change: ChangeAccountGroup,
  send?: typeof fetch,
): Promise<Result<AccountGroup>> {
  return call(patchAccountGroup({ path: { group: id }, body: change, meta: PROOF_META, fetch: send }))
}

// The server answers 204. The accounts stay, and lose what the group gave them.
export function deleteGroup(id: string, send?: typeof fetch): Promise<Result<void>> {
  return call(deleteAccountGroup({ path: { group: id }, fetch: send }))
}

// The server answers 204, also for an account that is in the group already. A group with the role admin
// needs the proof of the user.
export function addMember(
  group: string,
  account: string,
  body: NewGroupMember,
  send?: typeof fetch,
): Promise<Result<void>> {
  return call(addGroupMember({ path: { group, account }, body, meta: PROOF_META, fetch: send }))
}

// The server answers 204, and 404 for an account that is not in the group.
export function removeMember(group: string, account: string, send?: typeof fetch): Promise<Result<void>> {
  return call(removeGroupMember({ path: { group, account }, fetch: send }))
}

// The body is the whole set of rights. `tag` is the one of the read that the change was made over, as it
// came: the server refuses the change where the rights moved since (`stale-rights`).
export function setGroupRights(
  id: string,
  rights: RightsList,
  tag: string,
  send?: typeof fetch,
): Promise<Result<TaggedRights>> {
  return call(putGroupRights({ path: { group: id }, headers: { "if-match": tag }, body: rights, fetch: send }))
}
