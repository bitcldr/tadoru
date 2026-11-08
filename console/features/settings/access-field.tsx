import { RiCloseLine } from "@remixicon/react"
import { useEffect, useRef } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Input as TextInput } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import {
  type AccessFocus,
  type AccessRow,
  accessInput,
  addRow,
  removeRow,
  rowNames,
  rowsOfInput,
  type RowsChange,
} from "@/lib/drafts/access"

type AccessFieldProps = {
  // The id of the setting, which a refusal scrolls to, and of its label
  // and help.
  id: string
  fieldKey: string
  // The JSON text of the rows in the form (inputOf of lib/drafts/values.ts).
  input: string
  // The rows with the mark of an error, from invalidRows.
  invalid: readonly boolean[]
  onInput: (key: string, input: string) => void
}

// An access list, such as allow_recursion, for a writer. Each entry is a
// row: "Allow" or "Deny", the address or the subnet in the mono face, and
// "Remove". The console writes the `!` of a deny row. The order of the rows
// is the order of the file, and the longest prefix decides, so the rows have
// no control to move them. After "Add an entry" and "Remove", the focus goes
// where removeRow and addRow say, so a keyboard user keeps the place. A
// viewer sees the lines of ValueView instead.
export function AccessField({ id, fieldKey, input, invalid, onInput }: AccessFieldProps) {
  const { t } = useTranslation()
  const rows = rowsOfInput(input)
  const focus = useRef<AccessFocus | null>(null)
  const addId = `${id}-add`
  useEffect(() => {
    const target = focus.current
    if (target === null) return
    focus.current = null
    document.getElementById(target === "add" ? addId : entryId(id, target))?.focus()
  }, [input, id, addId])

  const put = (next: readonly AccessRow[]) => onInput(fieldKey, accessInput(next))
  const change = ({ rows: next, focus: target }: RowsChange) => {
    focus.current = target
    put(next)
  }
  const set = (index: number, row: Partial<AccessRow>) =>
    put(rows.map((old, other) => (other === index ? { ...old, ...row } : old)))

  return (
    <div
      id={id}
      tabIndex={-1}
      role="group"
      aria-labelledby={`${id}-label`}
      aria-describedby={`${id}-help`}
      className="flex w-full max-w-xl flex-col items-start gap-2 outline-none @4xl:max-w-none"
    >
      {rows.length === 0 ? <p className="text-muted-foreground text-sm">{t("settings.access.empty")}</p> : null}
      {rows.length === 0 ? null : (
        <ul className="flex w-full flex-col gap-2">
          {rows.map((row, index) => {
            const names = rowNames(index)
            return (
              <li key={index} className="flex w-full items-center gap-2">
                <NativeSelect
                  className="shrink-0"
                  aria-label={t(names.action.key, names.action.values)}
                  value={row.deny ? "deny" : "allow"}
                  onChange={(event) => set(index, { deny: event.target.value === "deny" })}
                >
                  <NativeSelectOption value="allow">{t("settings.access.allow")}</NativeSelectOption>
                  <NativeSelectOption value="deny">{t("settings.access.deny")}</NativeSelectOption>
                </NativeSelect>
                <TextInput
                  id={entryId(id, index)}
                  aria-label={t(names.entry.key, names.entry.values)}
                  aria-invalid={invalid[index] === true || undefined}
                  className="min-w-0 flex-1 font-mono"
                  placeholder={t("settings.access.placeholder")}
                  spellCheck={false}
                  autoComplete="off"
                  value={row.entry}
                  onChange={(event) => set(index, { entry: event.target.value })}
                />
                {/* Under 24rem of form, the button keeps its icon alone,
                    and its name stays "Remove entry 2". */}
                <Button
                  type="button"
                  variant="ghost"
                  className="shrink-0 @max-sm:size-8 @max-sm:px-0"
                  aria-label={t(names.remove.key, names.remove.values)}
                  onClick={() => change(removeRow(rows, index))}
                >
                  <RiCloseLine aria-hidden="true" className="@sm:hidden" />
                  <span className="@max-sm:hidden">{t("settings.access.remove")}</span>
                </Button>
              </li>
            )
          })}
        </ul>
      )}
      <Button id={addId} type="button" variant="outline" size="sm" onClick={() => change(addRow(rows))}>
        {t("settings.access.add")}
      </Button>
    </div>
  )
}

// The id of the input of the entry of a row.
function entryId(id: string, index: number): string {
  return `${id}-entry-${index}`
}
