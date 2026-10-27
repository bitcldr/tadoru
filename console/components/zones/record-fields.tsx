"use client"

import { RiAddLine, RiCloseLine } from "@remixicon/react"
import { type ReactNode, useEffect, useId, useRef } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Field, FieldContent, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Textarea } from "@/components/ui/textarea"
import { textOf } from "@/lib/phrase"
import {
  type AplForm,
  CAA_TAGS,
  type Choice,
  DIGEST_TYPES,
  DS_ALGORITHMS,
  FINGERPRINT_TYPES,
  type FormErrors,
  type RecordForm,
  SSHFP_ALGORITHMS,
  type TxtForm,
  withSplit,
} from "@/lib/zones/record-forms"
import { nameHint } from "@/lib/zones/records-draft"
import { withoutFinalDot } from "@/lib/zones/view"

type RecordFormFieldsProps = {
  form: RecordForm
  apex: string
  errors: FormErrors
  onChange: (form: RecordForm) => void
}

// The fields of the data of one record type, in one column. Each field
// carries `data-record-field="form.<field>"`, so the dialog can move the
// focus to the first field with an error.
export function RecordFormFields({ form, apex, errors, onChange }: RecordFormFieldsProps) {
  const { t } = useTranslation()
  const error = (field: string) => {
    const found = errors[field]
    return found ? textOf(found, t) : null
  }
  // The help of a name in the data ends with the rule of a name with no
  // final dot.
  const nameHelp = (help: string) => `${help} ${t("zones.fields.dataNameHelp", { zone: withoutFinalDot(apex) })}`
  const hintOf = (name: string) => {
    const hint = nameHint(name, apex)
    return hint ? t(hint.key, hint.values) : null
  }
  switch (form.type) {
    case "A":
    case "AAAA":
      return (
        <RecordInput
          field="form.address"
          label={form.type === "A" ? t("zones.fields.ipv4") : t("zones.fields.ipv6")}
          help={form.type === "A" ? t("zones.fields.ipv4Help") : t("zones.fields.ipv6Help")}
          value={form.address}
          onChange={(address) => onChange({ ...form, address })}
          error={error("address")}
        />
      )
    case "MX":
      return (
        <>
          <RecordInput
            field="form.preference"
            label={t("zones.fields.preference")}
            help={t("zones.fields.preferenceHelp")}
            value={form.preference}
            onChange={(preference) => onChange({ ...form, preference })}
            error={error("preference")}
            numeric
          />
          <RecordInput
            field="form.exchange"
            label={t("zones.fields.mailServer")}
            help={nameHelp(t("zones.fields.mailServerHelp"))}
            hint={hintOf(form.exchange)}
            value={form.exchange}
            onChange={(exchange) => onChange({ ...form, exchange })}
            error={error("exchange")}
          />
        </>
      )
    case "TXT":
      return <TxtStrings form={form} errors={errors} onChange={onChange} />
    case "HINFO":
      return (
        <>
          <RecordInput
            field="form.hardware"
            label={t("zones.fields.hardware")}
            value={form.hardware}
            onChange={(hardware) => onChange({ ...form, hardware })}
            error={error("hardware")}
          />
          <RecordInput
            field="form.system"
            label={t("zones.fields.system")}
            value={form.system}
            onChange={(system) => onChange({ ...form, system })}
            error={error("system")}
          />
        </>
      )
    case "RP":
      return (
        <>
          <RecordInput
            field="form.mailbox"
            label={t("zones.fields.mailbox")}
            help={nameHelp(t("zones.fields.mailboxHelp"))}
            hint={form.mailbox.includes("@") ? null : hintOf(form.mailbox)}
            value={form.mailbox}
            onChange={(mailbox) => onChange({ ...form, mailbox })}
            error={error("mailbox")}
          />
          <RecordInput
            field="form.textName"
            label={t("zones.fields.textName")}
            help={nameHelp(t("zones.fields.textNameHelp"))}
            hint={hintOf(form.textName)}
            value={form.textName}
            onChange={(textName) => onChange({ ...form, textName })}
            error={error("textName")}
          />
        </>
      )
    case "SRV":
    case "URI": {
      const numbers = (
        <>
          <RecordInput
            field="form.priority"
            label={t("zones.fields.priority")}
            help={t("zones.fields.preferenceHelp")}
            value={form.priority}
            onChange={(priority) => onChange({ ...form, priority })}
            error={error("priority")}
            numeric
          />
          <RecordInput
            field="form.weight"
            label={t("zones.fields.weight")}
            help={t("zones.fields.weightHelp")}
            value={form.weight}
            onChange={(weight) => onChange({ ...form, weight })}
            error={error("weight")}
            numeric
          />
        </>
      )
      if (form.type === "URI") {
        return (
          <>
            {numbers}
            <RecordInput
              field="form.uri"
              label={t("zones.fields.uri")}
              value={form.uri}
              onChange={(uri) => onChange({ ...form, uri })}
              error={error("uri")}
            />
          </>
        )
      }
      return (
        <>
          {numbers}
          <RecordInput
            field="form.port"
            label={t("zones.fields.port")}
            value={form.port}
            onChange={(port) => onChange({ ...form, port })}
            error={error("port")}
            numeric
          />
          <RecordInput
            field="form.target"
            label={t("zones.fields.target")}
            help={nameHelp(t("zones.fields.srvTargetHelp"))}
            hint={hintOf(form.target)}
            value={form.target}
            onChange={(target) => onChange({ ...form, target })}
            error={error("target")}
          />
        </>
      )
    }
    case "NAPTR":
      return (
        <>
          <RecordInput
            field="form.order"
            label={t("zones.fields.order")}
            help={t("zones.fields.orderHelp")}
            value={form.order}
            onChange={(order) => onChange({ ...form, order })}
            error={error("order")}
            numeric
          />
          <RecordInput
            field="form.preference"
            label={t("zones.fields.preference")}
            help={t("zones.fields.preferenceHelp")}
            value={form.preference}
            onChange={(preference) => onChange({ ...form, preference })}
            error={error("preference")}
            numeric
          />
          <RecordInput
            field="form.flags"
            label={t("zones.fields.flags")}
            help={t("zones.fields.flagsHelp")}
            value={form.flags}
            onChange={(flags) => onChange({ ...form, flags })}
            error={error("flags")}
          />
          <RecordInput
            field="form.service"
            label={t("zones.fields.service")}
            value={form.service}
            onChange={(service) => onChange({ ...form, service })}
            error={error("service")}
          />
          <RecordInput
            field="form.regexp"
            label={t("zones.fields.regexp")}
            value={form.regexp}
            onChange={(regexp) => onChange({ ...form, regexp })}
            error={error("regexp")}
          />
          <RecordInput
            field="form.replacement"
            label={t("zones.fields.replacement")}
            help={nameHelp(t("zones.fields.replacementHelp"))}
            hint={hintOf(form.replacement)}
            value={form.replacement}
            onChange={(replacement) => onChange({ ...form, replacement })}
            error={error("replacement")}
          />
        </>
      )
    case "CAA":
      return <CaaFields form={form} errors={errors} onChange={onChange} />
    case "DS":
      return (
        <>
          <RecordInput
            field="form.keyTag"
            label={t("zones.fields.keyTag")}
            value={form.keyTag}
            onChange={(keyTag) => onChange({ ...form, keyTag })}
            error={error("keyTag")}
            numeric
          />
          <RecordSelect
            field="form.algorithm"
            label={t("zones.fields.algorithm")}
            choices={DS_ALGORITHMS}
            value={form.algorithm}
            onChange={(algorithm) => onChange({ ...form, algorithm })}
            error={error("algorithm")}
          />
          <RecordSelect
            field="form.digestType"
            label={t("zones.fields.digestType")}
            choices={DIGEST_TYPES}
            value={form.digestType}
            onChange={(digestType) => onChange({ ...form, digestType })}
            error={null}
          />
          <HexInput
            field="form.digest"
            label={t("zones.fields.digest")}
            help={t("zones.fields.digestHelp")}
            value={form.digest}
            onChange={(digest) => onChange({ ...form, digest })}
            error={error("digest")}
          />
        </>
      )
    case "SSHFP":
      return (
        <>
          <RecordSelect
            field="form.algorithm"
            label={t("zones.fields.algorithm")}
            choices={SSHFP_ALGORITHMS}
            value={form.algorithm}
            onChange={(algorithm) => onChange({ ...form, algorithm })}
            error={error("algorithm")}
          />
          <RecordSelect
            field="form.fingerprintType"
            label={t("zones.fields.fingerprintType")}
            choices={FINGERPRINT_TYPES}
            value={form.fingerprintType}
            onChange={(fingerprintType) => onChange({ ...form, fingerprintType })}
            error={null}
          />
          <HexInput
            field="form.fingerprint"
            label={t("zones.fields.fingerprint")}
            help={t("zones.fields.fingerprintHelp")}
            value={form.fingerprint}
            onChange={(fingerprint) => onChange({ ...form, fingerprint })}
            error={error("fingerprint")}
          />
        </>
      )
    case "APL":
      return <AplNetworks form={form} errors={errors} onChange={onChange} />
    case "DHCID":
      return (
        <HexInput
          field="form.identity"
          label={t("zones.fields.dhcid")}
          help={t("zones.fields.dhcidHelp")}
          value={form.identity}
          onChange={(identity) => onChange({ ...form, identity })}
          error={error("identity")}
        />
      )
    default: {
      const label = form.type === "NS" ? t("zones.fields.nameServer") : t("zones.fields.target")
      const help = {
        CNAME: t("zones.fields.cnameHelp"),
        DNAME: t("zones.fields.dnameHelp"),
        PTR: t("zones.fields.ptrHelp"),
        NS: t("zones.fields.nameServerHelp"),
      }[form.type]
      return (
        <RecordInput
          field="form.target"
          label={label}
          help={nameHelp(help)}
          hint={hintOf(form.target)}
          value={form.target}
          onChange={(target) => onChange({ ...form, target })}
          error={error("target")}
        />
      )
    }
  }
}

type CaaForm = Extract<RecordForm, { type: "CAA" }>

// The name and the help of the value of each tag of CAA.
const CAA_VALUE = {
  issue: ["zones.fields.authority", "zones.fields.authorityHelp"],
  issuewild: ["zones.fields.authority", "zones.fields.authorityHelp"],
  issuemail: ["zones.fields.authority", "zones.fields.authorityHelp"],
  iodef: ["zones.fields.report", "zones.fields.reportHelp"],
  other: ["zones.fields.value", null],
} as const

// The words of each tag in the select of CAA.
const CAA_TAG_WORDS = {
  issue: "zones.fields.tagIssue",
  issuewild: "zones.fields.tagIssuewild",
  iodef: "zones.fields.tagIodef",
  issuemail: "zones.fields.tagIssuemail",
  other: "zones.fields.tagOther",
} as const

// The fields of CAA: "Critical", the tag, the name of another tag, and the
// value, whose name and help follow the tag.
function CaaFields({
  form,
  errors,
  onChange,
}: {
  form: CaaForm
  errors: FormErrors
  onChange: (form: CaaForm) => void
}) {
  const { t } = useTranslation()
  const id = useId()
  const error = (field: string) => {
    const found = errors[field]
    return found ? textOf(found, t) : null
  }
  const [valueLabel, valueHelp] = CAA_VALUE[form.tag]
  return (
    <>
      <Field orientation="horizontal">
        <Checkbox
          id={`${id}-critical`}
          data-record-field="form.critical"
          checked={form.critical}
          onCheckedChange={(critical) => onChange({ ...form, critical: critical === true })}
          aria-describedby={`${id}-critical-help`}
        />
        <FieldContent>
          <FieldLabel htmlFor={`${id}-critical`}>{t("zones.fields.critical")}</FieldLabel>
          <FieldDescription id={`${id}-critical-help`}>{t("zones.fields.criticalHelp")}</FieldDescription>
        </FieldContent>
      </Field>
      <Field>
        <FieldLabel htmlFor={`${id}-tag`}>{t("zones.fields.tag")}</FieldLabel>
        <NativeSelect
          id={`${id}-tag`}
          data-record-field="form.tag"
          value={form.tag}
          onChange={(event) => {
            const tag = CAA_TAGS.find((name) => name === event.target.value)
            if (tag !== undefined) onChange({ ...form, tag })
          }}
          className="w-full"
        >
          {CAA_TAGS.map((tag) => (
            <NativeSelectOption key={tag} value={tag}>
              {t(CAA_TAG_WORDS[tag])}
            </NativeSelectOption>
          ))}
        </NativeSelect>
      </Field>
      {form.tag === "other" ? (
        <RecordInput
          field="form.tagName"
          label={t("zones.fields.tagName")}
          value={form.tagName}
          onChange={(tagName) => onChange({ ...form, tagName })}
          error={error("tagName")}
        />
      ) : null}
      <RecordInput
        field="form.value"
        label={t(valueLabel)}
        help={valueHelp === null ? null : t(valueHelp)}
        value={form.value}
        onChange={(value) => onChange({ ...form, value })}
        error={error("value")}
      />
    </>
  )
}

type TxtStringsProps = {
  form: TxtForm
  errors: FormErrors
  onChange: (form: TxtForm) => void
}

// The strings of a TXT record, one text box for each row. A row with more
// than 255 bytes offers "Split into strings of 255 bytes". After an add, a
// remove or a split, the focus goes to the text box of a row, so a keyboard
// user does not lose the place.
function TxtStrings({ form, errors, onChange }: TxtStringsProps) {
  const { t } = useTranslation()
  const id = useId()
  const { strings } = form
  const focusRow = useRef<number | null>(null)
  useEffect(() => {
    if (focusRow.current === null) return
    document.getElementById(`${id}-${focusRow.current}`)?.focus()
    focusRow.current = null
  }, [strings, id])
  const setRow = (index: number, text: string) =>
    onChange({ ...form, strings: strings.map((old, at) => (at === index ? text : old)) })

  return (
    <div className="flex flex-col gap-4">
      {strings.map((text, index) => {
        const number = index + 1
        const rowId = `${id}-${index}`
        const found = errors[`strings.${index}`]
        const described = [`${id}-help`, found ? `${rowId}-error` : null].filter(Boolean).join(" ")
        return (
          <div key={index} role="group" aria-labelledby={`${rowId}-label`} className="flex flex-col gap-2">
            {/* The remove button and the split button sit outside the field,
                so they keep their own color when the field has an error. */}
            <div className="flex items-start gap-2">
              <Field data-invalid={found ? true : undefined} className="min-w-0 flex-1">
                <FieldLabel id={`${rowId}-label`} htmlFor={rowId}>
                  {t("zones.fields.string", { number })}
                </FieldLabel>
                <Textarea
                  id={rowId}
                  data-record-field={`form.strings.${index}`}
                  value={text}
                  // The fields hold no line end. Enter adds the record, as in
                  // the other fields, and a key pasted over several lines
                  // becomes one string.
                  onChange={(event) => setRow(index, event.target.value.replace(/[\r\n]/g, ""))}
                  onKeyDown={(event) => {
                    if (event.key !== "Enter" || event.nativeEvent.isComposing) return
                    event.preventDefault()
                    event.currentTarget.form?.requestSubmit()
                  }}
                  rows={1}
                  autoComplete="off"
                  spellCheck={false}
                  className="min-h-9 font-mono wrap-anywhere"
                  aria-invalid={found ? true : undefined}
                  aria-describedby={described}
                />
                {/* The help is the same for each row, so it shows once. */}
                {index === 0 ? (
                  <FieldDescription id={`${id}-help`}>{t("zones.fields.stringHelp")}</FieldDescription>
                ) : null}
                {found ? <FieldError id={`${rowId}-error`}>{textOf(found, t)}</FieldError> : null}
              </Field>
              {strings.length > 1 ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  className="mt-5.5"
                  aria-label={t("zones.fields.removeString", { number })}
                  onClick={() => {
                    focusRow.current = Math.min(index, strings.length - 2)
                    onChange({ ...form, strings: strings.filter((_, at) => at !== index) })
                  }}
                >
                  <RiCloseLine aria-hidden />
                </Button>
              ) : null}
            </div>
            {found?.key === "zones.fields.stringLong" ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="self-start"
                onClick={() => {
                  focusRow.current = index
                  onChange(withSplit(form, index))
                }}
              >
                {t("zones.fields.split")}
              </Button>
            ) : null}
          </div>
        )
      })}
      <Button
        type="button"
        variant="outline"
        className="self-start"
        onClick={() => {
          focusRow.current = strings.length
          onChange({ ...form, strings: [...strings, ""] })
        }}
      >
        <RiAddLine aria-hidden data-icon="inline-start" />
        {t("zones.fields.addString")}
      </Button>
    </div>
  )
}

type AplNetworksProps = {
  form: AplForm
  errors: FormErrors
  onChange: (form: AplForm) => void
}

// The networks of an APL record, one row each, with the check box "Leave
// this network out". After an add or a remove, the focus goes to the network
// of a row, as in the strings of TXT.
function AplNetworks({ form, errors, onChange }: AplNetworksProps) {
  const { t } = useTranslation()
  const id = useId()
  const { networks } = form
  const focusRow = useRef<number | null>(null)
  useEffect(() => {
    if (focusRow.current === null) return
    document.getElementById(`${id}-${focusRow.current}`)?.focus()
    focusRow.current = null
  }, [networks, id])
  const setRow = (index: number, row: Partial<AplForm["networks"][number]>) =>
    onChange({ ...form, networks: networks.map((old, at) => (at === index ? { ...old, ...row } : old)) })

  return (
    <div className="flex flex-col gap-4">
      {networks.map((row, index) => {
        const number = index + 1
        const rowId = `${id}-${index}`
        const found = errors[`networks.${index}`]
        const described = [`${id}-help`, found ? `${rowId}-error` : null].filter(Boolean).join(" ")
        return (
          <div key={index} role="group" aria-labelledby={`${rowId}-label`} className="flex flex-col gap-3">
            {/* The remove button sits outside the field, so it keeps its own
                color when the field has an error. */}
            <div className="flex items-start gap-2">
              <Field data-invalid={found ? true : undefined} className="min-w-0 flex-1">
                <FieldLabel id={`${rowId}-label`} htmlFor={rowId}>
                  {t("zones.fields.network", { number })}
                </FieldLabel>
                <Input
                  id={rowId}
                  data-record-field={`form.networks.${index}`}
                  value={row.network}
                  onChange={(event) => setRow(index, { network: event.target.value })}
                  autoComplete="off"
                  autoCapitalize="off"
                  autoCorrect="off"
                  spellCheck={false}
                  className="font-mono"
                  aria-invalid={found ? true : undefined}
                  aria-describedby={described}
                />
                {/* The help is the same for each row, so it shows once. */}
                {index === 0 ? (
                  <FieldDescription id={`${id}-help`}>{t("zones.fields.networkHelp")}</FieldDescription>
                ) : null}
                {found ? <FieldError id={`${rowId}-error`}>{textOf(found, t)}</FieldError> : null}
              </Field>
              {networks.length > 1 ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  className="mt-5.5"
                  aria-label={t("zones.fields.removeNetwork", { number })}
                  onClick={() => {
                    focusRow.current = Math.min(index, networks.length - 2)
                    onChange({ ...form, networks: networks.filter((_, at) => at !== index) })
                  }}
                >
                  <RiCloseLine aria-hidden />
                </Button>
              ) : null}
            </div>
            <Field orientation="horizontal">
              <Checkbox
                id={`${rowId}-out`}
                checked={row.leaveOut}
                onCheckedChange={(leaveOut) => setRow(index, { leaveOut: leaveOut === true })}
              />
              <FieldLabel htmlFor={`${rowId}-out`}>{t("zones.fields.leaveOut")}</FieldLabel>
            </Field>
          </div>
        )
      })}
      <Button
        type="button"
        variant="outline"
        className="self-start"
        onClick={() => {
          focusRow.current = networks.length
          onChange({ ...form, networks: [...networks, { network: "", leaveOut: false }] })
        }}
      >
        <RiAddLine aria-hidden data-icon="inline-start" />
        {t("zones.fields.addNetwork")}
      </Button>
    </div>
  )
}

type RecordSelectProps = {
  field: string
  label: string
  choices: Choice[]
  value: string
  onChange: (value: string) => void
  error: string | null
}

// A native select of the numbers of a registry, each shown with its name,
// such as ECDSAP256SHA256 (13). While no value is picked, it shows
// "Pick one".
function RecordSelect({ field, label, choices, value, onChange, error }: RecordSelectProps) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <NativeSelect
        id={id}
        data-record-field={field}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        className="w-full"
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-error` : undefined}
      >
        {value === "" ? <NativeSelectOption value="">{t("zones.fields.pick")}</NativeSelectOption> : null}
        {choices.map((choice) => (
          <NativeSelectOption key={choice.value} value={choice.value}>
            {`${choice.name} (${choice.value})`}
          </NativeSelectOption>
        ))}
      </NativeSelect>
      {error ? <FieldError id={`${id}-error`}>{error}</FieldError> : null}
    </Field>
  )
}

type HexInputProps = Omit<RecordInputProps, "hint" | "numeric"> & { help: string }

// A text box of hex or base64. It wraps a long value rather than scroll the
// dialog sideways. Pasted text can hold line ends, which the line leaves out.
function HexInput({ field, label, help, value, onChange, error }: HexInputProps) {
  const id = useId()
  const described = [`${id}-help`, error ? `${id}-error` : null].filter(Boolean).join(" ")
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Textarea
        id={id}
        data-record-field={field}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        // Enter adds the record, as in the other fields. A line end in
        // pasted text stays, and the line leaves it out.
        onKeyDown={(event) => {
          if (event.key !== "Enter" || event.nativeEvent.isComposing) return
          event.preventDefault()
          event.currentTarget.form?.requestSubmit()
        }}
        rows={2}
        autoComplete="off"
        autoCapitalize="off"
        autoCorrect="off"
        spellCheck={false}
        className="min-h-9 font-mono wrap-anywhere"
        aria-invalid={error ? true : undefined}
        aria-describedby={described}
      />
      <FieldDescription id={`${id}-help`}>{help}</FieldDescription>
      {error ? <FieldError id={`${id}-error`}>{error}</FieldError> : null}
    </Field>
  )
}

type RecordInputProps = {
  // The mark that the focus of an error finds, such as `ttl` or `form.target`.
  field: string
  label: string
  help?: ReactNode
  value: string
  onChange: (value: string) => void
  error: string | null
  // A note under the help, such as the name that the server would get.
  hint?: string | null
  // A narrow field of digits.
  numeric?: boolean
}

// A field in the mono face, because names and record data use it: its name,
// its help, a note, and its error, in that order.
export function RecordInput({
  field,
  label,
  help = null,
  value,
  onChange,
  error,
  hint = null,
  numeric = false,
}: RecordInputProps) {
  const id = useId()
  const described = [help === null ? null : `${id}-help`, hint ? `${id}-hint` : null, error ? `${id}-error` : null]
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Input
        id={id}
        data-record-field={field}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        inputMode={numeric ? "numeric" : undefined}
        autoComplete="off"
        spellCheck={false}
        className={numeric ? "max-w-32 font-mono" : "font-mono"}
        aria-invalid={error ? true : undefined}
        aria-describedby={described.filter(Boolean).join(" ") || undefined}
      />
      {help === null ? null : <FieldDescription id={`${id}-help`}>{help}</FieldDescription>}
      {/* The status stays mounted, so a screen reader reads each new note. */}
      <p id={`${id}-hint`} role="status" className="text-ochre text-sm font-medium empty:sr-only">
        {hint}
      </p>
      {error ? <FieldError id={`${id}-error`}>{error}</FieldError> : null}
    </Field>
  )
}
