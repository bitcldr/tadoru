import { type FormEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { ChoiceBox } from "@/components/forms/choice-box"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import type { DnsClientQuery } from "@/lib/api/dns-client"
import { textOf } from "@/lib/phrase"
import {
  type AskErrors,
  type AskField,
  type AskFields,
  NEW_FIELDS,
  queryOf,
  TRANSPORT_CHOICES,
  type TransportChoice,
} from "@/features/dns-client/ask"
import { transportWord } from "@/features/dns-client/reply"

type AskFormProps = {
  // The prefix of the ids of the fields. The page moves the focus to the field of a refusal by it.
  id: string
  // The refusal of the server, under the field that it names. A new ask of the form drops it.
  refusal: AskErrors
  // A query runs, so "Ask" waits for it.
  busy: boolean
  onAsk: (query: DnsClientQuery) => void
}

// The id of the input of a field, for its label and for the focus of a refusal.
export function fieldId(id: string, field: AskField): string {
  return `${id}-${field}`
}

// The form of the DNS client (docs/07-parity/04-tools.md, "The form of the DNS client"). It keeps
// its values in its own state, and nothing else does, so a move away loses them. "Ask" is never
// disabled while a query runs, so it keeps the focus: it only waits.
export function AskForm({ id, refusal, busy, onAsk }: AskFormProps) {
  const { t } = useTranslation()
  const [fields, setFields] = useState<AskFields>(NEW_FIELDS)
  const [checked, setChecked] = useState<AskErrors | null>(null)
  // A new refusal drops the errors of the last check of the form.
  const [seen, setSeen] = useState(refusal)
  if (seen !== refusal) {
    setSeen(refusal)
    setChecked(null)
  }
  const errors = checked ?? refusal
  const set = <K extends AskField>(key: K, value: AskFields[K]) => setFields((now) => ({ ...now, [key]: value }))

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    const check = queryOf(fields)
    if (!check.ok) {
      setChecked(check.errors)
      const first = Object.keys(check.errors)[0] as AskField | undefined
      if (first !== undefined) document.getElementById(fieldId(id, first))?.focus()
      return
    }
    setChecked({})
    onAsk(check.query)
  }

  const transports = TRANSPORT_CHOICES.map((choice: TransportChoice) => ({
    value: choice,
    label: choice === "auto" ? t("dnsClient.transports.auto") : textOf(transportWord(choice), t),
  }))
  // The help of a field, and its error while it shows, for a screen reader.
  const describedBy = (field: AskField, help: boolean) =>
    [help ? `${fieldId(id, field)}-help` : null, errors[field] === undefined ? null : `${fieldId(id, field)}-error`]
      .filter((part) => part !== null)
      .join(" ") || undefined
  const invalid = (field: AskField) => (errors[field] === undefined ? undefined : true)
  const error = (field: AskField) =>
    errors[field] === undefined ? null : (
      <FieldError id={`${fieldId(id, field)}-error`}>{textOf(errors[field], t)}</FieldError>
    )
  return (
    <form onSubmit={onSubmit} noValidate className="flex flex-col gap-5">
      <Field data-invalid={invalid("server")}>
        <FieldLabel htmlFor={fieldId(id, "server")}>{t("dnsClient.server")}</FieldLabel>
        <Input
          id={fieldId(id, "server")}
          value={fields.server}
          onChange={(event) => set("server", event.target.value)}
          placeholder={t("dnsClient.serverPlaceholder")}
          // The text can hold a token in the path of a DoH server, so the browser keeps no list of it.
          autoComplete="off"
          spellCheck={false}
          className="font-mono placeholder:font-sans"
          aria-invalid={invalid("server")}
          aria-describedby={describedBy("server", true)}
        />
        <FieldDescription id={`${fieldId(id, "server")}-help`} className="max-w-prose">
          {t("dnsClient.serverHelp")}
        </FieldDescription>
        {error("server")}
      </Field>
      <div className="grid gap-5 sm:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)_minmax(0,0.7fr)] sm:items-start">
        <Field data-invalid={invalid("transport")}>
          <FieldLabel htmlFor={fieldId(id, "transport")}>{t("dnsClient.transport")}</FieldLabel>
          <ChoiceBox
            id={fieldId(id, "transport")}
            value={fields.transport}
            choices={transports}
            onValueChange={(value) => set("transport", value as TransportChoice)}
            className="w-full"
            aria-invalid={invalid("transport")}
            aria-describedby={describedBy("transport", true)}
          />
          <FieldDescription id={`${fieldId(id, "transport")}-help`}>{t("dnsClient.transportHelp")}</FieldDescription>
          {error("transport")}
        </Field>
        <Field data-invalid={invalid("name")}>
          <FieldLabel htmlFor={fieldId(id, "name")}>{t("dnsClient.name")}</FieldLabel>
          <Input
            id={fieldId(id, "name")}
            value={fields.name}
            onChange={(event) => set("name", event.target.value)}
            autoComplete="off"
            spellCheck={false}
            className="font-mono"
            aria-invalid={invalid("name")}
            aria-describedby={describedBy("name", true)}
          />
          <FieldDescription id={`${fieldId(id, "name")}-help`}>{t("dnsClient.nameHelp")}</FieldDescription>
          {error("name")}
        </Field>
        <Field data-invalid={invalid("type")}>
          <FieldLabel htmlFor={fieldId(id, "type")}>{t("dnsClient.type")}</FieldLabel>
          <Input
            id={fieldId(id, "type")}
            value={fields.type}
            onChange={(event) => set("type", event.target.value)}
            placeholder="A"
            autoComplete="off"
            spellCheck={false}
            className="font-mono"
            aria-invalid={invalid("type")}
            aria-describedby={describedBy("type", true)}
          />
          <FieldDescription id={`${fieldId(id, "type")}-help`}>{t("dnsClient.typeHelp")}</FieldDescription>
          {error("type")}
        </Field>
      </div>
      <Button
        type="submit"
        aria-disabled={busy || undefined}
        className="w-full aria-disabled:opacity-50 sm:w-auto sm:self-start"
      >
        {t(busy ? "dnsClient.asking" : "dnsClient.submit")}
      </Button>
    </form>
  )
}
