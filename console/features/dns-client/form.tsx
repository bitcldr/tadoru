import { RiArrowRightSLine } from "@remixicon/react"
import { type FormEvent, useEffect, useState } from "react"
import { useTranslation } from "react-i18next"

import { ChoiceBox } from "@/components/forms/choice-box"
import { ColumnLayout } from "@/components/forms/column-layout"
import { HelpTip } from "@/components/forms/help-tip"
import { Button } from "@/components/ui/button"
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldError,
  FieldLabel,
  FieldLegend,
  FieldSet,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Switch } from "@/components/ui/switch"
import type { DnsClientQuery } from "@/lib/api/dns-client"
import { textOf } from "@/lib/phrase"
import {
  type AskErrors,
  type AskField,
  type AskFields,
  changedOptions,
  firstError,
  lockedFields,
  NEW_FIELDS,
  opensOptions,
  PAYLOAD_SIZE_DEFAULT,
  type QueryClass,
  queryOf,
  schemeTransport,
  shownErrors,
  shownTransport,
  TRANSPORT_CHOICES,
  TIMEOUT_DEFAULT_MS,
  transportAfterPick,
  type TransportChoice,
} from "@/features/dns-client/ask"
import { transportWord } from "@/features/dns-client/reply"
import { ServerBox } from "@/features/dns-client/server-box"

type AskFormProps = {
  // The prefix of the ids of the fields. The page moves the focus to the field of a refusal by it.
  id: string
  // The refusal of the server, under the field that it names. A new ask of the form drops it.
  refusal: AskErrors
  // A query runs, so "Ask" waits for it.
  busy: boolean
  onAsk: (query: DnsClientQuery) => void
  // The fields that are locked now (lockedFields), each time they change. The page reads them as a
  // reply lands, so a refusal of a locked field shows under the form (placeOf).
  onLockChange: (locked: ReadonlySet<AskField>) => void
}

// The id of the input of a field, for its label and for the focus of a refusal.
export function fieldId(id: string, field: AskField): string {
  return `${id}-${field}`
}

// The form of the DNS client (docs/07-parity/04-tools.md, "The form of the DNS client"). It keeps
// its values in its own state, and nothing else does, so a move away loses them. "Ask" is never
// disabled while a query runs, so it keeps the focus: it only waits. A refusal of a field of
// Options opens Options. Each field shows a short help, and its whole help opens from the info
// button beside its label. A field that another field sets is disabled, and its error does not
// show (lockedFields).
export function AskForm({ id, refusal, busy, onAsk, onLockChange }: AskFormProps) {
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
  // A scheme at the start of Server names the transport, so Transport shows it and cannot change
  // (ADR-084). The choice of the user stays in the fields, and comes back when the scheme goes.
  const scheme = schemeTransport(fields.server)
  // With a scheme, the body sends no transport, and without EDNS no DO bit and no payload size. So
  // a refusal of such a field is one of an ask before, and it does not show under a field that the
  // user cannot change.
  const locked = lockedFields(fields)
  const errors = shownErrors(checked ?? refusal, fields)
  // lockedFields gives one set for each lock, so this runs only when the lock changes.
  useEffect(() => onLockChange(locked), [locked, onLockChange])
  const set = <K extends AskField>(key: K, value: AskFields[K]) => setFields((now) => ({ ...now, [key]: value }))

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    const check = queryOf(fields)
    if (!check.ok) {
      setChecked(check.errors)
      if (opensOptions(check.errors)) setOpened(true)
      const first = firstError(check.errors)
      if (first !== null) {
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
  // The id of the short help of a field. A field that EDNS locks names it too, so a screen reader
  // says why the field is disabled.
  const helpId = (field: AskField) => `${fieldId(id, field)}-help`
  const invalid = (field: AskField) => (errors[field] === undefined ? undefined : true)
  const error = (field: AskField) =>
    errors[field] === undefined ? null : (
      <FieldError id={`${fieldId(id, field)}-error`}>{textOf(errors[field], t)}</FieldError>
    )
  const optionsId = `${id}-options`
  const changed = changedOptions(fields)
  return (
    <form onSubmit={onSubmit} noValidate className="@container flex flex-col gap-5">
      {/* The main fields read across, as Options does: from 56rem of the form, Name and Server fill
          the first row, and Transport and Type the second, with Ask at its end. The source keeps
          the order Name, Server, Transport, Type, Ask, which is the order of the keyboard and of a
          screen reader, and no class moves a field out of it. The two columns share the full width
          of the form, as the answer under them does (ADR-085). Options has the same gap of 3rem
          and no indent, so both of its columns start and end on the lines of these (ADR-086).
          Narrower, the fields and Ask stand in one column, at most 42rem wide, and Options opens
          under them, so Ask never moves (ADR-083). */}
      <ColumnLayout columns={2} className="max-w-2xl @4xl:gap-x-12">
        <Field data-invalid={invalid("name")}>
          <FieldHead id={fieldId(id, "name")} label={t("dnsClient.name")} help={t("dnsClient.nameHelp")} />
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
          <FieldDescription id={`${fieldId(id, "name")}-help`}>{t("dnsClient.nameShort")}</FieldDescription>
          {error("name")}
        </Field>
        <Field data-invalid={invalid("server")}>
          <FieldHead id={fieldId(id, "server")} label={t("dnsClient.server")} help={t("dnsClient.serverHelp")} />
          <ServerBox
            id={fieldId(id, "server")}
            value={fields.server}
            onChange={(text) => set("server", text)}
            // The text of a known server names its transport, so the transport follows it.
            onPick={(text) => set("transport", transportAfterPick(fields.transport, text))}
            placeholder={t("dnsClient.serverPlaceholder")}
            invalid={invalid("server")}
            describedBy={describedBy("server", true)}
          />
          <FieldDescription id={`${fieldId(id, "server")}-help`}>{t("dnsClient.serverShort")}</FieldDescription>
          {error("server")}
        </Field>
        <Field data-invalid={invalid("transport")}>
          <FieldHead
            id={fieldId(id, "transport")}
            label={t("dnsClient.transport")}
            help={t("dnsClient.transportHelp")}
          />
          <ChoiceBox
            id={fieldId(id, "transport")}
            value={shownTransport(fields)}
            choices={transports}
            onValueChange={(value) => set("transport", value as TransportChoice)}
            disabled={locked.has("transport")}
            className="w-full"
            aria-invalid={invalid("transport")}
            aria-describedby={describedBy("transport", true)}
          />
          {scheme === null ? (
            <FieldDescription id={`${fieldId(id, "transport")}-help`}>{t("dnsClient.transportShort")}</FieldDescription>
          ) : (
            <FieldDescription id={`${fieldId(id, "transport")}-help`}>
              {t("dnsClient.transportSet", { scheme: `${scheme}://`, transport: textOf(transportWord(scheme), t) })}
            </FieldDescription>
          )}
          {error("transport")}
        </Field>
        {/* Type and Ask share the second column. Ask sits on the line of the input: the empty line
            above it is as high as a label. */}
        <div className="flex flex-col gap-5 @4xl:flex-row @4xl:items-start @4xl:gap-4">
          <Field data-invalid={invalid("type")} className="min-w-0 @4xl:flex-1">
            <FieldHead id={fieldId(id, "type")} label={t("dnsClient.type")} help={t("dnsClient.typeHelp")} />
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
            <FieldDescription id={`${fieldId(id, "type")}-help`}>{t("dnsClient.typeShort")}</FieldDescription>
            {error("type")}
          </Field>
          <div className="flex flex-col gap-2 sm:items-start">
            <span aria-hidden="true" className="hidden min-h-6 @4xl:block" />
            <Button
              type="submit"
              aria-disabled={busy || undefined}
              className="w-full aria-disabled:opacity-50 sm:w-auto"
            >
              {t(busy ? "dnsClient.asking" : "dnsClient.submit")}
            </Button>
          </div>
        </div>
      </ColumnLayout>
      {/* The options stand in three groups, each a fieldset with its heading, in a fixed order
          (ADR-086): the question, EDNS and the attempts. From 56rem of the form, the groups fill two
          columns row by row, in the order of the source, which is the order of the keyboard and of
          a screen reader: the question and EDNS side by side, then the attempts. Each cell holds a
          whole group, so the fields that belong together stay together. In each group the switches
          come first and the field with an input last, and the DO bit and the payload size stand
          under "Send EDNS", at the start of its label. While EDNS is off, those two are disabled,
          so no field moves. Options has no border and no indent, and the gap of the main fields,
          so its columns are theirs. Narrower, the groups stand in one column (ADR-082, ADR-085). */}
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
          {changed === 0 ? t("dnsClient.options.title") : t("dnsClient.options.changed", { count: changed })}
        </Button>
        <ColumnLayout columns={2} id={optionsId} hidden={!opened} className="max-w-2xl gap-y-8 @4xl:gap-x-12">
          <OptionGroup legend={t("dnsClient.options.groups.question")}>
            <Toggle
              id={fieldId(id, "recursion")}
              label={t("dnsClient.options.recursion")}
              short={t("dnsClient.recursionShort")}
              help={t("dnsClient.recursionHelp")}
              checked={fields.recursion}
              onChange={(on) => set("recursion", on)}
            />
            <Toggle
              id={fieldId(id, "checkingDisabled")}
              label={t("dnsClient.options.checkingDisabled")}
              short={t("dnsClient.checkingDisabledShort")}
              help={t("dnsClient.checkingDisabledHelp")}
              checked={fields.checkingDisabled}
              onChange={(on) => set("checkingDisabled", on)}
            />
            <Field data-invalid={invalid("class")}>
              <FieldHead
                id={fieldId(id, "class")}
                label={t("dnsClient.options.class")}
                help={t("dnsClient.classHelp")}
              />
              <ChoiceBox
                id={fieldId(id, "class")}
                value={fields.class}
                choices={classes}
                onValueChange={(value) => set("class", value as QueryClass)}
                className="w-full sm:w-80 @4xl:w-full"
                aria-invalid={invalid("class")}
                aria-describedby={describedBy("class", true)}
              />
              <FieldDescription id={`${fieldId(id, "class")}-help`}>{t("dnsClient.classShort")}</FieldDescription>
              {error("class")}
            </Field>
          </OptionGroup>
          <OptionGroup legend={t("dnsClient.options.groups.edns")}>
            <Toggle
              id={fieldId(id, "edns")}
              label={t("dnsClient.options.edns")}
              short={t("dnsClient.ednsShort")}
              help={t("dnsClient.ednsHelp")}
              checked={fields.edns}
              onChange={(on) => set("edns", on)}
            />
            {/* The DO bit and the payload size live in the OPT record, so they stand under "Send
                EDNS", at the start of its label: the indent is the width of a switch and its gap.
                Without EDNS they stay in place, disabled, and the query does not send them. */}
            <div className="flex flex-col gap-5 pl-10">
              <Toggle
                id={fieldId(id, "dnssec")}
                label={t("dnsClient.options.dnssec")}
                short={t("dnsClient.dnssecShort")}
                help={t("dnsClient.dnssecHelp")}
                checked={fields.dnssec}
                onChange={(on) => set("dnssec", on)}
                disabled={locked.has("dnssec")}
                lockedBy={helpId("edns")}
                error={error("dnssec")}
              />
              <NumberField
                id={fieldId(id, "payloadSize")}
                label={t("dnsClient.options.payloadSize")}
                short={t("dnsClient.payloadSizeShort")}
                help={t("dnsClient.payloadSizeHelp")}
                value={fields.payloadSize}
                placeholder={String(PAYLOAD_SIZE_DEFAULT)}
                onChange={(text) => set("payloadSize", text)}
                disabled={locked.has("payloadSize")}
                lockedBy={helpId("edns")}
                error={error("payloadSize")}
              />
            </div>
          </OptionGroup>
          <OptionGroup legend={t("dnsClient.options.groups.attempts")}>
            <Toggle
              id={fieldId(id, "tcpAfterTruncation")}
              label={t("dnsClient.options.tcpAfterTruncation")}
              short={t("dnsClient.tcpAfterTruncationShort")}
              help={t("dnsClient.tcpAfterTruncationHelp")}
              checked={fields.tcpAfterTruncation}
              onChange={(on) => set("tcpAfterTruncation", on)}
            />
            <NumberField
              id={fieldId(id, "timeout")}
              label={t("dnsClient.options.timeout")}
              short={t("dnsClient.timeoutShort")}
              help={t("dnsClient.timeoutHelp")}
              value={fields.timeout}
              placeholder={String(TIMEOUT_DEFAULT_MS)}
              onChange={(text) => set("timeout", text)}
              error={error("timeout")}
            />
          </OptionGroup>
        </ColumnLayout>
      </div>
    </form>
  )
}

type FieldHeadProps = {
  // The id of the input that the label names.
  id: string
  label: string
  // The whole help, which the info button opens.
  help: string
}

// The label of a field and the info button beside it (03-design-system.md, "Layout"). The button
// stays out of the label, so a click on the label still focuses the input. The line is as high as
// the button, so the inputs of one row start on one line, and as high as the empty line above Ask,
// so Ask starts on the line of the input of Type. The button sits at the top of the line: in the
// middle, it makes the line a pixel higher. The label and the button are inline, so a long label
// that wraps on a phone keeps the button after its last word, not at the edge.
function FieldHead({ id, label, help }: FieldHeadProps) {
  const { t } = useTranslation()
  return (
    <div className="min-h-6 leading-6">
      <FieldLabel htmlFor={id} className="inline align-middle">
        {label}
      </FieldLabel>{" "}
      <span className="inline-flex align-top">
        <HelpTip label={label} help={help} about={t("dnsClient.about", { label })} />
      </span>
    </div>
  )
}

type OptionGroupProps = {
  // The heading of the group.
  legend: string
  children: React.ReactNode
}

// A group of Options: a fieldset, so a screen reader names the group of each field, with its
// heading over its fields. The heading is the legend of shadcn, larger than a label. `min-w-0`
// lets the group shrink to its column, as a fieldset takes the width of its content by default.
function OptionGroup({ legend, children }: OptionGroupProps) {
  return (
    <FieldSet className="min-w-0 gap-5">
      <FieldLegend className="mb-3">{legend}</FieldLegend>
      {children}
    </FieldSet>
  )
}

type ToggleProps = {
  id: string
  label: string
  // The short help under the label, and the whole help of the info button.
  short: string
  help: string
  checked: boolean
  onChange: (on: boolean) => void
  // Another field sets this one, so it shows but does not change (lockedFields).
  disabled?: boolean
  // The id of the short help of the field that locks this one, which describes it while it is
  // disabled.
  lockedBy?: string
  error?: React.ReactNode
}

// A switch with its label, its info button and its short help beside it. The switch sits in the
// middle of a box as high as the line of the label (`h-6`, the `min-h-6` of FieldHead), so the
// switch, the label and the info button share one line, and the short help starts under the label.
function Toggle({ id, label, short, help, checked, onChange, disabled = false, lockedBy, error = null }: ToggleProps) {
  return (
    <Field
      orientation="horizontal"
      data-disabled={disabled || undefined}
      data-invalid={error === null ? undefined : true}
    >
      <span className="flex h-6 shrink-0 items-center">
        <Switch
          id={id}
          checked={checked}
          onCheckedChange={onChange}
          disabled={disabled}
          aria-describedby={describedIds(id, disabled ? lockedBy : undefined, error !== null)}
        />
      </span>
      <FieldContent>
        <FieldHead id={id} label={label} help={help} />
        <FieldDescription id={`${id}-help`}>{short}</FieldDescription>
        {error}
      </FieldContent>
    </Field>
  )
}

type NumberFieldProps = {
  id: string
  label: string
  short: string
  help: string
  value: string
  placeholder: string
  onChange: (text: string) => void
  // Another field sets this one, so it shows but does not change (lockedFields).
  disabled?: boolean
  // The id of the short help of the field that locks this one, as for Toggle.
  lockedBy?: string
  error: React.ReactNode
}

// A field of a whole number. Its placeholder is the default of the server, which an empty field
// takes.
function NumberField({
  id,
  label,
  short,
  help,
  value,
  placeholder,
  onChange,
  disabled = false,
  lockedBy,
  error,
}: NumberFieldProps) {
  return (
    <Field data-disabled={disabled || undefined} data-invalid={error === null ? undefined : true}>
      <FieldHead id={id} label={label} help={help} />
      <Input
        id={id}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        inputMode="numeric"
        placeholder={placeholder}
        disabled={disabled}
        autoComplete="off"
        className="w-full tabular-nums sm:w-40 @4xl:w-full"
        aria-invalid={error === null ? undefined : true}
        aria-describedby={describedIds(id, disabled ? lockedBy : undefined, error !== null)}
      />
      <FieldDescription id={`${id}-help`}>{short}</FieldDescription>
      {error}
    </Field>
  )
}

// The ids that describe the control of an option: its short help, the short help of the field that
// locks it while it is disabled, and its error while it shows.
function describedIds(id: string, lockedBy: string | undefined, error: boolean): string {
  return [`${id}-help`, lockedBy, error ? `${id}-error` : undefined].filter((part) => part !== undefined).join(" ")
}
