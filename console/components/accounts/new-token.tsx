"use client"

import { type FormEvent, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import type { Busy } from "@/components/accounts/form"
import { TextField } from "@/components/forms/text-field"
import { ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import type { Problem } from "@/lib/api/problem"
import { createToken } from "@/lib/api/tokens"

type NewTokenProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
  // Reads the tokens again after the server made the token.
  onDone: () => void
}

// "New token": an optional label, then the token once. The server shows the
// token this once only, and the token acts as the user. So the token lives
// in the state of the dialog only: it goes to no storage, no address, no
// log and no toast (ADR-003). Closing the dialog drops it.
export function NewTokenDialog({ open, onOpenChange, onDone }: NewTokenProps) {
  const { t } = useTranslation()
  // While the token shows, a click outside the dialog does not close it,
  // so the user does not lose the token by mistake. "Close" and Escape do.
  const [showing, setShowing] = useState(false)
  // While the server makes the token, the dialog does not close, so the
  // token always shows.
  const [busy, setBusy] = useState(false)
  const change = (next: boolean) => {
    if (busy) return
    if (!next) setShowing(false)
    onOpenChange(next)
  }
  return (
    <Dialog open={open} onOpenChange={change} disablePointerDismissal={showing}>
      <DialogContent showCloseButton={false} className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("yourAccount.newToken")}</DialogTitle>
        </DialogHeader>
        {/* The form is there only while the dialog is open. Closing the
            dialog unmounts it at once, and the token with it. */}
        {open ? (
          <NewTokenForm
            busy={busy}
            setBusy={setBusy}
            onShow={() => setShowing(true)}
            onClose={() => change(false)}
            onDone={onDone}
          />
        ) : null}
      </DialogContent>
    </Dialog>
  )
}

type NewTokenFormProps = Busy & { onShow: () => void; onClose: () => void; onDone: () => void }

function NewTokenForm({ busy, setBusy, onShow, onClose, onDone }: NewTokenFormProps) {
  const { t } = useTranslation()
  const [label, setLabel] = useState("")
  const [problem, setProblem] = useState<Problem | null>(null)
  // The token that the server made, shown once.
  const [token, setToken] = useState<string | null>(null)

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true)
    setProblem(null)
    const answer = await createToken(label.trim() || undefined)
    setBusy(false)
    if (!answer.ok) {
      setProblem(answer.problem)
      return
    }
    setToken(answer.data.token)
    onShow()
    onDone()
  }

  if (token !== null) return <ShownToken token={token} onClose={onClose} />

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex flex-col gap-4">
      <ProblemLines problem={problem} />
      <fieldset disabled={busy} className="flex flex-col gap-4">
        <TextField
          label="yourAccount.tokenLabel"
          help="yourAccount.tokenLabelHelp"
          value={label}
          onChange={setLabel}
          autoComplete="off"
        />
      </fieldset>
      <DialogFooter>
        <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
          {t("feedback.cancel")}
        </Button>
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("yourAccount.makeToken")}
        </Button>
      </DialogFooter>
    </form>
  )
}

// The token in a read-only input in the mono face, with "Copy" where the
// browser has a clipboard. The clipboard needs a secure context, so a page
// over plain HTTP has no "Copy", and the user selects the text instead.
function ShownToken({ token, onClose }: { token: string; onClose: () => void }) {
  const { t } = useTranslation()
  const id = useId()
  const input = useRef<HTMLInputElement>(null)
  const [copied, setCopied] = useState(false)
  const canCopy = typeof navigator !== "undefined" && navigator.clipboard !== undefined

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(token)
      setCopied(true)
    } catch {
      // The browser refused the clipboard. Select the token, so the user
      // can copy it by hand.
      input.current?.select()
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <DialogDescription id={`${id}-once`}>{t("yourAccount.tokenOnce")}</DialogDescription>
      <div className="flex gap-2">
        <Input
          ref={input}
          readOnly
          value={token}
          aria-label={t("tokens.token")}
          aria-describedby={`${id}-once`}
          spellCheck={false}
          autoComplete="off"
          className="font-mono"
          onFocus={(event) => event.currentTarget.select()}
        />
        {canCopy ? (
          <Button type="button" variant="outline" onClick={() => void copy()}>
            {copied ? t("yourAccount.copied") : t("yourAccount.copy")}
          </Button>
        ) : null}
      </div>
      <DialogFooter>
        <Button type="button" onClick={onClose}>
          {t("yourAccount.close")}
        </Button>
      </DialogFooter>
    </div>
  )
}
