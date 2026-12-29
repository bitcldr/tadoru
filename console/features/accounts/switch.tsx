import { useMutation } from "@tanstack/react-query"
import { type FormEvent, type ReactNode, type RefObject, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { ProblemLines } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { type Busy, OwnProof } from "@/features/accounts/form"
import { accountSwitch, changedLists } from "@/features/accounts/reads"
import { useOwnProof } from "@/features/accounts/use-own-proof"
import { useQuestion } from "@/features/accounts/use-question"
import { useRefusalFocus } from "@/features/accounts/use-refusal-focus"
import { accountMenuId, turnedOffPhrase, turnedOnPhrase } from "@/features/accounts/view"
import { useKept } from "@/hooks/use-kept"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Problem } from "@/lib/api/problem"
import { refusesProof } from "@/lib/api/proof"
import { runSecret } from "@/lib/api/secret-change"
import { failed, info, saved } from "@/lib/feedback/toast"
import { inputsEdited, takesDone } from "@/lib/form-close"
import { textOf } from "@/lib/phrase"

type Named = { id: string; name: string }

export type AccountSwitcher = {
  turnOff: (account: Named) => void
  // `asksPassword` is true for an account with administrator rights.
  turnOn: (account: Named, asksPassword: boolean) => void
  // True while a switch runs.
  busy: boolean
  // The question and the form, for the page to place.
  dialog: ReactNode
}

// "Turn off" and "Turn on" of an account on the Accounts page. Both ask first. An account with
// administrator rights turns on in a form with the password of the user. If the server asks for that
// password after the question, because the page did not know of the rights, the form takes the place of the
// question. `tab` is the tab of the accounts, which takes the focus after a switch.
export function useAccountSwitch(tab: RefObject<HTMLElement | null>): AccountSwitcher {
  const { t } = useTranslation()
  const { mutateAsync } = useMutation(accountSwitch())
  // The form that is open, with the refusal of the question that it follows.
  const [form, setForm] = useState<TurnOnForm | null>(null)
  const [sending, setSending] = useState(false)
  const alive = useUnmountSignal()
  const { asked, ask, busy, problem, question } = useQuestion<Named & { off: boolean }>({
    tab,
    send: async ({ id, name, off }) => {
      const answer = await mutateAsync({ id, off })
      if (answer.ok) {
        const done = off
          ? turnedOffPhrase(name, answer.data.sessions_ended)
          : turnedOnPhrase(name, answer.data.tokens_again, answer.data.tokens_resting)
        saved(textOf(done, t))
      } else if (answer.problem.status === 404) info(t("accounts.gone"))
      // No answer came, so the question closes and the lists say what happened. A refusal stays in the question,
      // and needs a toast only where the page has gone.
      else if (changedLists(answer) || alive().aborted) failed(answer.problem, t)
      return answer
    },
    refused: (refusal, { id, name, off }) => {
      if (off || !refusesProof(refusal)) return "stay"
      setForm({ id, name, refusal })
      return "leave"
    },
  })
  const words = asked?.off ? "accounts.turnOff" : "accounts.turnOn"
  return {
    turnOff: (account) => ask({ ...account, off: true }),
    turnOn: (account, asksPassword) => {
      if (asksPassword) setForm({ ...account, refusal: null })
      else ask({ ...account, off: false })
    },
    busy: busy || sending,
    dialog: (
      <>
        {asked ? (
          <Ask
            {...question}
            question={t(`${words}Title`, { name: asked.name })}
            description={t(`${words}Description`)}
            action={t(words)}
          >
            <ProblemLines problem={problem} />
          </Ask>
        ) : null}
        <TurnOnDialog form={form} tab={tab} busy={sending} setBusy={setSending} onClose={() => setForm(null)} />
      </>
    ),
  }
}

type TurnOnForm = Named & { refusal: Problem | null }

type TurnOnProps = Busy & { form: TurnOnForm | null; tab: RefObject<HTMLElement | null>; onClose: () => void }

function TurnOnDialog({ form, tab, busy, setBusy, onClose }: TurnOnProps) {
  const { t } = useTranslation()
  // The last account stays while the drawer slides out.
  const last = useKept(form)
  // A switch reads the lists again, so the menu button of the row is off then, and the tab takes the focus.
  const toTab = useRef(false)
  const close = (switched: boolean) => {
    toTab.current = switched
    onClose()
  }
  return (
    <FormDrawer
      open={form !== null}
      title={t("accounts.turnOnForm", { name: last?.name ?? "" })}
      description={t("accounts.turnOnDescription")}
      onClose={() => close(false)}
      finalFocus={() => {
        const menu = toTab.current || last === null ? null : document.getElementById(accountMenuId(last.id))
        return menu ?? tab.current
      }}
    >
      {/* Closing the drawer drops the form, and the password with it. */}
      {last ? (
        <TurnOnFields form={last} open={form !== null} busy={busy} setBusy={setBusy} onDone={() => close(true)} />
      ) : null}
    </FormDrawer>
  )
}

// `open` is false while the drawer slides out: the form then sends nothing.
type TurnOnFieldsProps = Busy & { form: TurnOnForm; open: boolean; onDone: () => void }

function TurnOnFields({ form, open, busy, setBusy, onDone }: TurnOnFieldsProps) {
  const { t } = useTranslation()
  const { mutateAsync: send, reset } = useMutation(accountSwitch())
  // A form that went during the send does not close the drawer that opened after it.
  const alive = useUnmountSignal()
  const { problemId, refused } = useRefusalFocus()
  const [problem, setProblem] = useState<Problem | null>(null)
  const own = useOwnProof(form.refusal)

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open)) return
    setBusy(true)
    setProblem(null)
    const answer = await own
      .sendWith((proof) => runSecret(send, reset, { id: form.id, off: false, ...proof }))
      .finally(() => setBusy(false))
    if (answer.ok) {
      const { tokens_again: again, tokens_resting: resting } = answer.data
      saved(textOf(turnedOnPhrase(form.name, again, resting), t))
    } else if (answer.problem.status === 404) info(t("accounts.gone"))
    // As in the question: with no answer the switch can have worked, and a form that went shows no refusal.
    else if (changedLists(answer) || alive().aborted) failed(answer.problem, t)
    else {
      if (own.takes(answer.problem)) return
      setProblem(answer.problem)
      refused()
      return
    }
    if (!alive().aborted) onDone()
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <ProblemLines problem={problem} id={problemId} />
        <fieldset disabled={busy} className="flex flex-col gap-4">
          <OwnProof own={own} help="accounts.turnOnPasswordHelp" />
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited={inputsEdited({ own: "" }, { own: own.typed })} sending={busy}>
        <FormDrawerCancel />
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("accounts.turnOn")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
