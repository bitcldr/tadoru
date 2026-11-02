import { RiAddLine, RiCloseLine } from "@remixicon/react"
import { useId, useRef } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { type FieldsProps, RecordInput, useFieldError, useNameWords, useRowFocus } from "@/features/zones/fields/parts"
import type { SvcbForm } from "@/features/zones/record-forms"
import { aliasParams, nextRow, paramNotes, SVC_KEYS, type SvcParam, withKey } from "@/features/zones/svc-params"

// The help of the value of each key, which says what the key does. The
// select shows the name of the key, which is data, as a record type is. A
// key with no value shows a line in place of the value.
const KEY_HELP = {
  mandatory: "zones.fields.mandatoryHelp",
  alpn: "zones.fields.alpnHelp",
  "no-default-alpn": null,
  port: "zones.fields.portHelp",
  ipv4hint: "zones.fields.ipv4hintHelp",
  ech: "zones.fields.echHelp",
  ipv6hint: "zones.fields.ipv6hintHelp",
  dohpath: "zones.fields.dohpathHelp",
  another: "zones.fields.anotherHelp",
} as const

type SvcbFieldsProps = FieldsProps<SvcbForm> & { apex: string }

// The fields of SVCB and HTTPS: the priority, the target, and the rows of
// Parameters, each a key and its value. "Another key" adds Key number under
// Key. After an add or a remove, the focus goes to the key of a row, as in
// the strings of TXT.
export function SvcbFields({ form, apex, errors, onChange }: SvcbFieldsProps) {
  const { t } = useTranslation()
  const id = useId()
  const error = useFieldError(errors)
  const { nameHelp, hintOf } = useNameWords(apex)
  const { params } = form
  const focusRow = useRowFocus(id, params)
  const addButton = useRef<HTMLButtonElement>(null)
  const notes = paramNotes(params)
  const setRow = (index: number, change: (row: SvcParam) => SvcParam) =>
    onChange({ ...form, params: params.map((old, at) => (at === index ? change(old) : old)) })

  return (
    <>
      <RecordInput
        field="form.priority"
        label={t("zones.fields.priority")}
        help={t("zones.fields.svcPriorityHelp")}
        value={form.priority}
        onChange={(priority) => onChange({ ...form, priority })}
        error={error("priority")}
        numeric
      />
      <RecordInput
        field="form.target"
        label={t("zones.fields.target")}
        help={nameHelp(t("zones.fields.svcTargetHelp"))}
        hint={hintOf(form.target)}
        value={form.target}
        onChange={(target) => onChange({ ...form, target })}
        error={error("target")}
      />
      <FieldSet className="gap-3">
        <FieldLegend variant="label" className="mb-0">
          {t("zones.fields.params")}
        </FieldLegend>
        <FieldDescription>{t("zones.fields.paramsHelp")}</FieldDescription>
        {/* The status stays mounted, so a screen reader reads the note when
            it comes. */}
        <p role="status" className="text-ochre text-sm font-medium empty:sr-only">
          {aliasParams(form.priority, params) ? t("zones.fields.aliasParams") : null}
        </p>
        {params.map((row, index) => {
          const number = index + 1
          const rowId = `${id}-${index}`
          const valueHelp = KEY_HELP[row.key]
          const keyError = error(`params.${index}.key`)
          const numberError = error(`params.${index}.number`)
          const valueError = error(`params.${index}.value`)
          const valueNote = notes[`params.${index}.value`]
          return (
            <div
              key={index}
              role="group"
              aria-label={t("zones.fields.param", { number })}
              className="grid grid-cols-[minmax(0,1fr)_auto] items-start gap-x-2 gap-y-3 sm:grid-cols-[11rem_minmax(0,1fr)_auto]"
            >
              <Field data-invalid={keyError ? true : undefined} className="col-start-1 row-start-1">
                <FieldLabel htmlFor={rowId}>{t("zones.fields.key")}</FieldLabel>
                <NativeSelect
                  id={rowId}
                  data-record-field={`form.params.${index}.key`}
                  value={row.key}
                  onChange={(event) => {
                    const { value } = event.target
                    const key = value === "another" ? value : SVC_KEYS.find((name) => name === value)
                    if (key !== undefined) setRow(index, (old) => withKey(old, key))
                  }}
                  className={row.key === "another" ? "w-full" : "w-full font-mono"}
                  aria-invalid={keyError ? true : undefined}
                  aria-describedby={
                    [valueHelp === null ? `${rowId}-none` : null, keyError ? `${rowId}-key-error` : null]
                      .filter(Boolean)
                      .join(" ") || undefined
                  }
                >
                  {SVC_KEYS.map((key) => (
                    <NativeSelectOption key={key} value={key} className="font-mono">
                      {key}
                    </NativeSelectOption>
                  ))}
                  <NativeSelectOption value="another" className="font-sans">
                    {t("zones.fields.anotherKey")}
                  </NativeSelectOption>
                </NativeSelect>
                {keyError ? <FieldError id={`${rowId}-key-error`}>{keyError}</FieldError> : null}
              </Field>
              {row.key === "another" ? (
                <Field
                  data-invalid={numberError ? true : undefined}
                  className="col-span-2 row-start-2 sm:col-span-1 sm:col-start-1"
                >
                  <FieldLabel htmlFor={`${rowId}-number`}>{t("zones.fields.keyNumber")}</FieldLabel>
                  <Input
                    id={`${rowId}-number`}
                    data-record-field={`form.params.${index}.number`}
                    value={row.number}
                    onChange={(event) => {
                      const number = event.target.value
                      setRow(index, (old) => (old.key === "another" ? { ...old, number } : old))
                    }}
                    inputMode="numeric"
                    autoComplete="off"
                    className="font-mono"
                    aria-invalid={numberError ? true : undefined}
                    aria-describedby={[`${rowId}-number-help`, numberError ? `${rowId}-number-error` : null]
                      .filter(Boolean)
                      .join(" ")}
                  />
                  <FieldDescription id={`${rowId}-number-help`}>{t("zones.fields.keyNumberHelp")}</FieldDescription>
                  {numberError ? <FieldError id={`${rowId}-number-error`}>{numberError}</FieldError> : null}
                </Field>
              ) : null}
              <div
                className={
                  row.key === "another"
                    ? "col-span-2 row-start-3 sm:col-span-1 sm:col-start-2 sm:row-span-2 sm:row-start-1"
                    : "col-span-2 row-start-2 sm:col-span-1 sm:col-start-2 sm:row-start-1"
                }
              >
                {valueHelp === null ? (
                  <p id={`${rowId}-none`} className="text-muted-foreground text-sm sm:mt-7.5">
                    {t("zones.fields.noValue")}
                  </p>
                ) : (
                  <Field data-invalid={valueError ? true : undefined}>
                    <FieldLabel htmlFor={`${rowId}-value`}>{t("zones.fields.value")}</FieldLabel>
                    <Input
                      id={`${rowId}-value`}
                      data-record-field={`form.params.${index}.value`}
                      value={row.value}
                      onChange={(event) => {
                        const value = event.target.value
                        setRow(index, (old) => ({ ...old, value }))
                      }}
                      inputMode={row.key === "port" ? "numeric" : undefined}
                      autoComplete="off"
                      autoCapitalize="off"
                      autoCorrect="off"
                      spellCheck={false}
                      className="font-mono"
                      aria-invalid={valueError ? true : undefined}
                      aria-describedby={[
                        `${rowId}-help`,
                        valueNote ? `${rowId}-note` : null,
                        valueError ? `${rowId}-error` : null,
                      ]
                        .filter(Boolean)
                        .join(" ")}
                    />
                    <FieldDescription id={`${rowId}-help`}>{t(valueHelp)}</FieldDescription>
                    {valueNote ? (
                      <p id={`${rowId}-note`} className="text-ochre text-sm font-medium">
                        {t(valueNote.key, valueNote.values)}
                      </p>
                    ) : null}
                    {valueError ? <FieldError id={`${rowId}-error`}>{valueError}</FieldError> : null}
                  </Field>
                )}
              </div>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="col-start-2 row-start-1 mt-5.5 sm:col-start-3"
                aria-label={t("zones.fields.removeParam", { number })}
                onClick={() => {
                  // With no row left, the focus goes to "Add a parameter".
                  if (params.length === 1) addButton.current?.focus()
                  else focusRow(Math.min(index, params.length - 2))
                  onChange({ ...form, params: params.filter((_, at) => at !== index) })
                }}
              >
                <RiCloseLine aria-hidden />
              </Button>
            </div>
          )
        })}
        <Button
          ref={addButton}
          type="button"
          variant="outline"
          className="self-start"
          onClick={() => {
            focusRow(params.length)
            onChange({ ...form, params: [...params, nextRow(params)] })
          }}
        >
          <RiAddLine aria-hidden data-icon="inline-start" />
          {t("zones.fields.addParam")}
        </Button>
      </FieldSet>
    </>
  )
}
