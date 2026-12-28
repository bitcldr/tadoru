import { useMutation, useQuery } from "@tanstack/react-query"
import { type FormEvent, useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { Failure, Loading, ProblemLines } from "@/components/feedback/states"
import { ChoiceBox } from "@/components/forms/choice-box"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { type Busy, OwnPasswordField } from "@/features/accounts/form"
import { accountsToAdd, memberProblemKey } from "@/features/accounts/group-view"
import { accountsQuery, memberAdd } from "@/features/accounts/reads"
import { useOwnPassword } from "@/features/accounts/use-own-password"
import { useRefusalFocus } from "@/features/accounts/use-refusal-focus"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { AccountGroup } from "@/lib/api/account-groups"
import type { Problem } from "@/lib/api/problem"
import { proofOf } from "@/lib/api/proof"
import { runSecret } from "@/lib/api/secret-change"
import { info, saved } from "@/lib/feedback/toast"
import { inputsEdited, takesDone } from "@/lib/form-close"

type MemberDialogProps = {
  group: AccountGroup
  open: boolean
  onClose: () => void
  // The drawer has slid out, so the panel comes back.
  onClosed: () => void
}

// "Add member" in the form drawer: one account that is not in the group. A group of administrators also
// asks for the password of the user. The panel of the group moves the focus once the form is gone.
export function MemberDialog({ group, open, onClose, onClosed }: MemberDialogProps) {
  const { t } = useTranslation()
  // While the request runs, nothing closes the drawer.
  const [busy, setBusy] = useState(false)
  return (
    <FormDrawer
      open={open}
      title={t("groups.addMemberTo", { name: group.name })}
      onClose={onClose}
      onClosed={onClosed}
      finalFocus={() => false}
    >
      <MemberForm group={group} open={open} busy={busy} setBusy={setBusy} onClose={onClose} />
    </FormDrawer>
  )
}

// `open` is false while the drawer slides out: the form then sends nothing.
type MemberFormProps = Busy & Pick<MemberDialogProps, "group" | "open" | "onClose">

function MemberForm({ group, open, busy, setBusy, onClose }: MemberFormProps) {
  const { t } = useTranslation()
  const id = useId()
  const accounts = useQuery(accountsQuery())
  const { mutateAsync, reset } = useMutation(memberAdd())
  // A form that went during the send does not close the drawer that opened after it.
  const alive = useUnmountSignal()
  const { problemId, refused } = useRefusalFocus()
  const [account, setAccount] = useState("")
  const [missing, setMissing] = useState(false)
  const [problem, setProblem] = useState<Problem | null>(null)
  const own = useOwnPassword()
  // The server asked for the password where the group had another role as the form opened.
  const [asked, setAsked] = useState(false)
  const needsOwn = asked || group.role === "admin"
  const choices = accounts.data ? accountsToAdd(accounts.data, group) : null
  const picked = choices?.find((each) => each.id === account)

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open)) return
    setMissing(picked === undefined)
    if (picked === undefined) {
      document.getElementById(id)?.focus()
      return
    }
    setBusy(true)
    setProblem(null)
    const answer = await own
      .sendWith((mine) =>
        runSecret(mutateAsync, reset, { group: group.id, account: picked.id, body: needsOwn ? proofOf(mine) : {} }),
      )
      .finally(() => setBusy(false))
    if (answer.ok) saved(t("groups.memberAdded", { account: picked.name, name: group.name }))
    else if (answer.problem.status === 404) info(t("groups.memberGone"))
    else if (own.takes(answer.problem)) {
      setAsked(true)
      return
    } else {
      const words = memberProblemKey(answer.problem)
      setProblem(words === null ? answer.problem : { ...answer.problem, title: t(words), detail: undefined })
      refused()
      return
    }
    if (!alive().aborted) onClose()
  }

  let field: React.ReactNode
  if (choices === null) {
    field =
      accounts.error === null ? (
        <Loading rows={1} className="h-9" />
      ) : (
        <Failure problem={accounts.error} onRetry={() => void accounts.refetch()} busy={accounts.isFetching} />
      )
  } else if (choices.length === 0) {
    field = <p className="text-sm">{t("groups.everyAccount")}</p>
  } else {
    field = (
      <Field>
        <FieldLabel htmlFor={id}>{t("groups.account")}</FieldLabel>
        <ChoiceBox
          id={id}
          className="w-full"
          value={account}
          choices={choices.map((each) => ({ value: each.id, label: each.name, mono: true }))}
          onValueChange={(next) => {
            setAccount(next)
            setMissing(false)
          }}
          placeholder={t("groups.pickAccount")}
          aria-invalid={missing ? true : undefined}
          aria-describedby={`${id}-help${missing ? ` ${id}-error` : ""}`}
        />
        <FieldDescription id={`${id}-help`}>{t("groups.accountHelp")}</FieldDescription>
        {missing ? <FieldError id={`${id}-error`}>{t("groups.accountMissing")}</FieldError> : null}
      </Field>
    )
  }
  const ready = choices !== null && choices.length > 0
  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <ProblemLines problem={problem} id={problemId} />
        <fieldset disabled={busy} className="flex flex-col gap-4">
          {field}
          {ready && needsOwn ? <OwnPasswordField own={own} help="groups.memberPasswordHelp" /> : null}
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited={inputsEdited({ account: "", own: "" }, { account, own: own.value })} sending={busy}>
        <FormDrawerCancel />
        {ready ? (
          <Button type="submit" disabled={busy} aria-busy={busy}>
            {t("groups.addMember")}
          </Button>
        ) : null}
      </FormDrawerFooter>
    </form>
  )
}
