import { useMutation } from "@tanstack/react-query"
import { type FormEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { type Busy, OwnProof, RoleField } from "@/features/accounts/form"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { TextField } from "@/components/forms/text-field"
import { ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { accountChange, factorPhrase, givesAdmin, roleChoices, roleHelp } from "@/features/accounts/view"
import { editChange } from "@/features/accounts/reads"
import { useOwnProof } from "@/features/accounts/use-own-proof"
import { useRefusalFocus } from "@/features/accounts/use-refusal-focus"
import { useKept } from "@/hooks/use-kept"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { AccountRow } from "@/lib/api/accounts"
import type { Problem } from "@/lib/api/problem"
import { runSecret } from "@/lib/api/secret-change"
import { saved } from "@/lib/feedback/toast"
import { inputsEdited, takesDone } from "@/lib/form-close"
import { textOf } from "@/lib/phrase"

type EditProps = {
  // The account to change, or null while the drawer is closed.
  account: AccountRow | null
  onClose: () => void
}

// "Edit" in the form drawer: the name, the shown name and the role
// of an account. The form sends only the fields that changed. With no
// change, it sends nothing. An edit that makes an administrator also asks for
// the password of the user. A line says whether the second factor of the account is on.
export function EditAccountDialog({ account, onClose }: EditProps) {
  const { t } = useTranslation()
  // While the request runs, nothing closes the drawer.
  const [busy, setBusy] = useState(false)
  // The last account stays while the drawer slides out. Each open starts a
  // new form, because the drawer keys its form by the count of the opens.
  const last = useKept(account)
  const open = account !== null
  return (
    <FormDrawer open={open} title={t("accounts.edit")} onClose={onClose}>
      {last ? <EditForm account={last} open={open} busy={busy} setBusy={setBusy} onClose={onClose} /> : null}
    </FormDrawer>
  )
}

// `open` is false while the drawer slides out: the form then sends nothing.
type EditFormProps = Busy & { account: AccountRow; open: boolean; onClose: () => void }

function EditForm({ account, open, busy, setBusy, onClose }: EditFormProps) {
  const { t } = useTranslation()
  // The change marks the accounts, the tokens and the history stale.
  const { mutateAsync: send, reset } = useMutation(editChange())
  // A form that went during the send, such as by the back gesture of a
  // phone, does not close the drawer that opened after it.
  const alive = useUnmountSignal()
  // A refusal moves the focus to its words at the top.
  const { problemId, refused } = useRefusalFocus()
  // What the form opened with, so a close asks only after a change. The
  // role is text, because the list keeps a role of a later server.
  const [opened] = useState(() => ({ name: account.name, display: account.display ?? "", role: account.role, own: "" }))
  const [name, setName] = useState(opened.name)
  const [display, setDisplay] = useState(opened.display)
  const [role, setRole] = useState<string>(opened.role)
  const [problem, setProblem] = useState<Problem | null>(null)
  const own = useOwnProof()
  // The server asked for the password of the user where the form did not show the field. No edit
  // that this form sends gets that answer from the server of today. It is for a later server that
  // asks for the password in more cases.
  const [asked, setAsked] = useState(false)
  const needsOwn = asked || givesAdmin(account.role, role)

  function pickRole(next: string) {
    setRole(next)
    setAsked(false)
    // A field that goes keeps no password, because the server checks each one that comes.
    if (!givesAdmin(account.role, next)) own.clear()
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open)) return
    const change = accountChange(account, { name, role, display })
    if (change === null) {
      onClose()
      return
    }
    setBusy(true)
    setProblem(null)
    const answer = await own
      .sendWith((proof) => runSecret(send, reset, { id: account.id, change: { ...change, ...proof } }))
      .finally(() => setBusy(false))
    if (!answer.ok) {
      if (own.takes(answer.problem)) {
        setAsked(true)
        return
      }
      setProblem(answer.problem)
      refused()
      return
    }
    saved(t("accounts.edited", { name: answer.data.name }))
    if (!alive().aborted) onClose()
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <ProblemLines problem={problem} id={problemId} />
        <fieldset disabled={busy} className="flex flex-col gap-4">
          <TextField
            label="accounts.name"
            help="accounts.nameHelp"
            value={name}
            onChange={setName}
            autoComplete="off"
            required
          />
          <TextField
            label="accounts.display"
            help="accounts.displayHelp"
            value={display}
            onChange={setDisplay}
            autoComplete="off"
          />
          <RoleField value={role} choices={roleChoices(account.role)} onChange={pickRole} help={roleHelp(role)} />
          <dl className="flex flex-wrap gap-x-3 text-sm">
            <dt className="text-muted-foreground">{t("accounts.secondFactor")}</dt>
            <dd className="tabular-nums">{textOf(factorPhrase(account), t)}</dd>
          </dl>
          {needsOwn ? <OwnProof own={own} help="accounts.ownPasswordHelp" /> : null}
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited={inputsEdited(opened, { name, display, role, own: own.typed })} sending={busy}>
        <FormDrawerCancel />
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("accounts.saveEdit")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
