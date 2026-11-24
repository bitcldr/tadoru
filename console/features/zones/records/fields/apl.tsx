import { RiAddLine, RiCloseLine } from "@remixicon/react"
import { useId } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { type FieldsProps, useRowFocus } from "@/features/zones/records/fields/parts"
import { textOf } from "@/lib/phrase"
import type { AplForm } from "@/features/zones/records/record-forms"

// The networks of an APL record, one row each, with the check box "Leave
// this network out". After an add or a remove, the focus goes to the network
// of a row, as in the strings of TXT.
export function AplFields({ form, errors, onChange }: FieldsProps<AplForm>) {
  const { t } = useTranslation()
  const id = useId()
  const { networks } = form
  const focusRow = useRowFocus(id, networks)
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
                    focusRow(Math.min(index, networks.length - 2))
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
          focusRow(networks.length)
          onChange({ ...form, networks: [...networks, { network: "", leaveOut: false }] })
        }}
      >
        <RiAddLine aria-hidden data-icon="inline-start" />
        {t("zones.fields.addNetwork")}
      </Button>
    </div>
  )
}
