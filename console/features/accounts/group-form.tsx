import { useMutation } from "@tanstack/react-query"
import { type FormEvent, useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { TextField } from "@/components/forms/text-field"
import { Button } from "@/components/ui/button"
import { type Busy, OwnPasswordField, RoleField } from "@/features/accounts/form"
import { groupChange, groupRoleChoices, nameProblem, NEW_GROUP_ROLE } from "@/features/accounts/group-view"
import { groupAdd, groupEdit } from "@/features/accounts/reads"
import { useOwnPassword } from "@/features/accounts/use-own-password"
import { useRefusalFocus } from "@/features/accounts/use-refusal-focus"
import { givesAdmin } from "@/features/accounts/view"
import { useKept } from "@/hooks/use-kept"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { AccountGroup, GroupRole } from "@/lib/api/account-groups"
import type { Problem } from "@/lib/api/problem"
import { proofOf } from "@/lib/api/proof"
import { runSecret } from "@/lib/api/secret-change"
import { info, saved } from "@/lib/feedback/toast"
import { inputsEdited, takesDone } from "@/lib/form-close"

type GroupDialogProps = {
  // The group to change, "new" for "Add group", or null while the drawer is closed.
  group: AccountGroup | "new" | null
  onClose: () => void
  // Where the focus goes as the drawer closes.
  finalFocus: () => HTMLElement | true
}

// "Add group" and "Edit" in the form drawer: the name and the role of a group. A group that becomes one of
// administrators also asks for the password of the user, because each member is an administrator then.
export function GroupDialog({ group, onClose, finalFocus }: GroupDialogProps) {
  const { t } = useTranslation()
  // While the request runs, nothing closes the drawer.
  const [busy, setBusy] = useState(false)
  // The last group stays while the drawer slides out. The drawer starts a new form at each open.
  const item = useKept(group)
  const open = group !== null
  return (
    <FormDrawer
      open={open}
      title={t(item === "new" ? "groups.add" : "groups.editTitle")}
      onClose={onClose}
      finalFocus={finalFocus}
    >
      {item ? (
        <GroupForm group={item === "new" ? null : item} open={open} busy={busy} setBusy={setBusy} onClose={onClose} />
      ) : null}
    </FormDrawer>
  )
}

// `open` is false while the drawer slides out: the form then sends nothing.
type GroupFormProps = Busy & { group: AccountGroup | null; open: boolean; onClose: () => void }

function GroupForm({ group, open, busy, setBusy, onClose }: GroupFormProps) {
  const { t } = useTranslation()
  const { mutateAsync: sendAdd, reset: resetAdd } = useMutation(groupAdd())
  const { mutateAsync: sendEdit, reset: resetEdit } = useMutation(groupEdit())
  // A form that went during the send, such as by the back gesture of a phone, does not close the drawer
  // that opened after it.
  const alive = useUnmountSignal()
  const { problemId, refused } = useRefusalFocus()
  const [opened] = useState(() => ({ name: group?.name ?? "", role: group?.role ?? NEW_GROUP_ROLE, own: "" }))
  const [name, setName] = useState(opened.name)
  const [role, setRole] = useState<GroupRole>(opened.role)
  // The refusal at the top of the form, and the one under the name.
  const [problem, setProblem] = useState<Problem | null>(null)
  const [nameError, setNameError] = useState<string | null>(null)
  const nameInput = useRef<HTMLInputElement>(null)
  const [nameRefusals, setNameRefusals] = useState(0)
  useEffect(() => {
    if (nameRefusals > 0) nameInput.current?.focus()
  }, [nameRefusals])
  const own = useOwnPassword()
  // The server asked for the password where the form did not show the field, such as for a group that
  // another person changed meanwhile.
  const [asked, setAsked] = useState(false)
  const before: string = group?.role ?? ""
  const needsOwn = asked || givesAdmin(before, role)

  function pickRole(next: GroupRole) {
    setRole(next)
    setAsked(false)
    // A field that goes keeps no password, because the server checks each one that comes.
    if (!givesAdmin(before, next)) own.clear()
  }

  function send(mine: string) {
    if (group === null) return runSecret(sendAdd, resetAdd, { name, role, ...proofOf(mine) })
    const change = groupChange(opened, { name, role })
    return change === null
      ? null
      : runSecret(sendEdit, resetEdit, { id: group.id, change: { ...change, ...proofOf(mine) } })
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open)) return
    if (group !== null && groupChange(opened, { name, role }) === null) {
      onClose()
      return
    }
    setBusy(true)
    setProblem(null)
    setNameError(null)
    const answer = await own.sendWith(async (mine) => send(mine)).finally(() => setBusy(false))
    if (answer === null) return
    if (answer.ok) {
      saved(t(group === null ? "groups.added" : "groups.edited", { name: answer.data.name }))
      if (!alive().aborted) onClose()
      return
    }
    if (own.takes(answer.problem)) {
      setAsked(true)
      return
    }
    if (group !== null && answer.problem.status === 404) {
      info(t("groups.gone"))
      if (!alive().aborted) onClose()
      return
    }
    const words = nameProblem(answer.problem)
    if (words !== null) {
      setNameError(words)
      setNameRefusals((count) => count + 1)
      return
    }
    setProblem(answer.problem)
    refused()
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <ProblemLines problem={problem} id={problemId} />
        <fieldset disabled={busy} className="flex flex-col gap-4">
          <TextField
            label="groups.name"
            help="groups.nameHelp"
            value={name}
            onChange={setName}
            autoComplete="off"
            required
            error={nameError}
            inputRef={nameInput}
          />
          <RoleField
            value={role}
            choices={groupRoleChoices(opened.role)}
            // Each choice is a role of the server.
            onChange={(next) => pickRole(next as GroupRole)}
            help={role === NEW_GROUP_ROLE ? "groups.limitedHelp" : "groups.roleHelp"}
          />
          {needsOwn ? <OwnPasswordField own={own} help="groups.ownPasswordHelp" /> : null}
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited={inputsEdited(opened, { name, role, own: own.value })} sending={busy}>
        <FormDrawerCancel />
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t(group === null ? "groups.add" : "groups.save")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
