import { RiArrowRightSLine } from "@remixicon/react"
import { type FormEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { ChoiceBox } from "@/components/forms/choice-box"
import { Button } from "@/components/ui/button"
import { Field, FieldContent, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Switch } from "@/components/ui/switch"
import type { DnsClientQuery } from "@/lib/api/dns-client"
import { textOf } from "@/lib/phrase"
import {
  type AskErrors,
  type AskField,
  type AskFields,
  NEW_FIELDS,
  opensOptions,
  type QueryClass,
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
// disabled while a query runs, so it keeps the focus: it only waits. A refusal of a field of
// Options opens Options.
export function AskForm({ id, refusal, busy, onAsk }: AskFormProps) {
  const { t } = useTranslation()
  const [fields, setFields] = useState<AskFields>(NEW_FIELDS)
  const [checked, setChecked] = useState<AskErrors | null>(null)
  const [opened, setOpened] = useState(false)
  // A refusal that names a field of Options opens Options once, as it lands.
  const [seen, setSeen] = useState(refusal)
  if (seen !== refusal) {
    setSeen(refusal)
    setChecked(null)
    if (opensOptions(refusal)) setOpened(true)
  }
  const errors = checked ?? refusal
  const set = <K extends AskField>(key: K, value: AskFields[K]) => setFields((now) => ({ ...now, [key]: value }))

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    const check = queryOf(fields)
    if (!check.ok) {
      setChecked(check.errors)
      if (opensOptions(check.errors)) setOpened(true)
      const first = Object.keys(check.errors)[0] as AskField | undefined
      if (first !== undefined) {
        // The field may sit in Options, which opens in this render, so the focus waits for it.
        window.setTimeout(() => document.getElementById(fieldId(id, first))?.focus(), 0)
      }
      return
    }
    setChecked({})
    onAsk(check.query)
  }

  const transports = TRANSPORT_CHOICES.map((choice: TransportChoice) => ({
    value: choice,
    label: choice === "auto" ? t("dnsClient.transports.auto") : textOf(transportWord(choice), t),
  }))
  const classes = (["IN", "CH"] as const).map((each) => ({ value: each, label: t(`dnsClient.classes.${each}`) }))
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
  const optionsId = `${id}-options`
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
      <div className="flex flex-col gap-4">
        <Button
          type="button"
          variant="ghost"
          className="-ml-3 self-start"
          aria-expanded={opened}
          aria-controls={optionsId}
          onClick={() => setOpened((now) => !now)}
        >
          <RiArrowRightSLine
            aria-hidden="true"
            className={`transition-transform motion-reduce:transition-none ${opened ? "rotate-90" : ""}`}
          />
          {t("dnsClient.options.title")}
        </Button>
        <div id={optionsId} hidden={!opened} className="flex max-w-2xl flex-col gap-5 border-l pl-4">
          <Field data-invalid={invalid("class")}>
            <FieldLabel htmlFor={fieldId(id, "class")}>{t("dnsClient.options.class")}</FieldLabel>
            <ChoiceBox
              id={fieldId(id, "class")}
              value={fields.class}
              choices={classes}
              onValueChange={(value) => set("class", value as QueryClass)}
              className="w-full sm:w-80"
              aria-invalid={invalid("class")}
              aria-describedby={describedBy("class", true)}
            />
            <FieldDescription id={`${fieldId(id, "class")}-help`}>{t("dnsClient.classHelp")}</FieldDescription>
            {error("class")}
          </Field>
          <Toggle
            id={fieldId(id, "recursion")}
            label={t("dnsClient.options.recursion")}
            help={t("dnsClient.recursionHelp")}
            checked={fields.recursion}
            onChange={(on) => set("recursion", on)}
          />
          <Toggle
            id={fieldId(id, "checkingDisabled")}
            label={t("dnsClient.options.checkingDisabled")}
            help={t("dnsClient.checkingDisabledHelp")}
            checked={fields.checkingDisabled}
            onChange={(on) => set("checkingDisabled", on)}
          />
          <Toggle
            id={fieldId(id, "edns")}
            label={t("dnsClient.options.edns")}
            help={t("dnsClient.ednsHelp")}
            checked={fields.edns}
            onChange={(on) => set("edns", on)}
          />
          {/* The DO bit and the payload size live in the OPT record, so they hide without EDNS. */}
          {fields.edns ? (
            <>
              <Toggle
                id={fieldId(id, "dnssec")}
                label={t("dnsClient.options.dnssec")}
                help={t("dnsClient.dnssecHelp")}
                checked={fields.dnssec}
                onChange={(on) => set("dnssec", on)}
                error={error("dnssec")}
              />
              <NumberField
                id={fieldId(id, "payloadSize")}
                label={t("dnsClient.options.payloadSize")}
                help={t("dnsClient.payloadSizeHelp")}
                value={fields.payloadSize}
                placeholder="1232"
                onChange={(text) => set("payloadSize", text)}
                error={error("payloadSize")}
              />
            </>
          ) : null}
          <Toggle
            id={fieldId(id, "tcpAfterTruncation")}
            label={t("dnsClient.options.tcpAfterTruncation")}
            help={t("dnsClient.tcpAfterTruncationHelp")}
            checked={fields.tcpAfterTruncation}
            onChange={(on) => set("tcpAfterTruncation", on)}
          />
          <NumberField
            id={fieldId(id, "timeout")}
            label={t("dnsClient.options.timeout")}
            help={t("dnsClient.timeoutHelp")}
            value={fields.timeout}
            placeholder="3000"
            onChange={(text) => set("timeout", text)}
            error={error("timeout")}
          />
        </div>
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

type ToggleProps = {
  id: string
  label: string
  help: string
  checked: boolean
  onChange: (on: boolean) => void
  error?: React.ReactNode
}

// A switch with its label and its help beside it.
function Toggle({ id, label, help, checked, onChange, error = null }: ToggleProps) {
  return (
    <Field orientation="horizontal" data-invalid={error === null ? undefined : true}>
      <Switch
        id={id}
        checked={checked}
        onCheckedChange={onChange}
        aria-describedby={error === null ? `${id}-help` : `${id}-help ${id}-error`}
      />
      <FieldContent>
        <FieldLabel htmlFor={id}>{label}</FieldLabel>
        <FieldDescription id={`${id}-help`}>{help}</FieldDescription>
        {error}
      </FieldContent>
    </Field>
  )
}

type NumberFieldProps = {
  id: string
  label: string
  help: string
  value: string
  placeholder: string
  onChange: (text: string) => void
  error: React.ReactNode
}

// A field of a whole number. Its placeholder is the default of the server, which an empty field
// takes.
function NumberField({ id, label, help, value, placeholder, onChange, error }: NumberFieldProps) {
  return (
    <Field data-invalid={error === null ? undefined : true}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Input
        id={id}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        inputMode="numeric"
        placeholder={placeholder}
        autoComplete="off"
        className="w-full tabular-nums sm:w-40"
        aria-invalid={error === null ? undefined : true}
        aria-describedby={error === null ? `${id}-help` : `${id}-help ${id}-error`}
      />
      <FieldDescription id={`${id}-help`}>{help}</FieldDescription>
      {error}
    </Field>
  )
}
