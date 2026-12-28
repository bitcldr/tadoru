import { useQuery } from "@tanstack/react-query"
import { type FormEvent, useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { Line } from "@/components/path/stops"
import { Button } from "@/components/ui/button"
import {
  Combobox,
  ComboboxCollection,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxGroup,
  ComboboxInput,
  ComboboxItem,
  ComboboxLabel,
  ComboboxList,
  ComboboxTrigger,
} from "@/components/ui/combobox"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { InputGroupAddon, InputGroupButton } from "@/components/ui/input-group"
import { devicesQuery } from "@/lib/api/devices"
import type { SearchAsk } from "@/lib/api/search"
import type { Phrase } from "@/lib/phrase"
import { askOf, type FieldErrors, type SearchFields } from "@/features/search-lists/ask"
import { useCan } from "@/hooks/use-can"

// The name of clients.toml for every other device.
const DEFAULT = "default"

type SearchFormProps = {
  // The prefix of the ids of the fields. The page moves the focus to the device field by it.
  id: string
  // The keys of the address, which fill the fields. A new address fills them again.
  fields: SearchFields
  // The errors of the fields: the check of the address, or the device that clients.toml lost.
  errors: FieldErrors
  // A search runs, so "Search" waits for it.
  busy: boolean
  // Gets the ask of a search that the check takes, with the name as the user typed it.
  onSearch: (ask: SearchAsk, typed: string) => void
}

// The fields of a new address. A device by its name shows its name, and `default` its words.
function fieldsOf(fields: SearchFields, everyOther: string) {
  const device: DeviceText =
    fields.device === undefined && fields.client !== undefined
      ? { text: fields.client === DEFAULT ? everyOther : fields.client, picked: fields.client }
      : { text: fields.device ?? "", picked: null }
  return { name: fields.name ?? "", type: fields.type ?? "", device }
}

// One row of three fields and "Search", in a <form>, so Enter searches. Under 40rem the fields
// stack. Each field shows its label, its help and its error, in that order. A refused field sends
// nothing. The form stays mounted when the address changes, so the focus stays on "Search".
// "Search" is never disabled while a search runs, so it keeps the focus: it only waits.
export function SearchForm({ id, fields, errors, busy, onSearch }: SearchFormProps) {
  const { t } = useTranslation()
  const devices = useDevices()
  const address = JSON.stringify(fields)
  const [seen, setSeen] = useState(address)
  const [values, setValues] = useState(() => fieldsOf(fields, t("search.everyOther")))
  const [refused, setRefused] = useState<FieldErrors | null>(null)
  // Back, Forward and a link give a new address, which fills the fields again.
  if (seen !== address) {
    setSeen(address)
    setValues(fieldsOf(fields, t("search.everyOther")))
    setRefused(null)
  }
  const { name, type, device } = values
  const shown = refused ?? errors

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    const typed = device.picked === null ? { device: device.text } : { client: device.picked }
    const check = askOf({ name, type, ...typed }, devices.names)
    if (!check.ok) {
      setRefused(check.errors)
      return
    }
    setRefused(null)
    onSearch(check.ask, name.trim())
  }

  // The help of a field, and its error while it shows, for a screen reader.
  const describedBy = (field: string, error: Phrase | undefined) =>
    error === undefined ? `${id}-${field}-help` : `${id}-${field}-help ${id}-${field}-error`
  return (
    <form
      onSubmit={onSubmit}
      noValidate
      className="grid gap-4 sm:grid-cols-[minmax(0,1.4fr)_minmax(0,1.4fr)_minmax(0,0.8fr)_auto] sm:items-start"
    >
      <Field data-invalid={shown.name === undefined ? undefined : true}>
        <FieldLabel htmlFor={`${id}-name`}>{t("search.name")}</FieldLabel>
        <Input
          id={`${id}-name`}
          value={name}
          onChange={(event) => setValues({ ...values, name: event.target.value })}
          autoComplete="off"
          spellCheck={false}
          className="font-mono"
          aria-invalid={shown.name === undefined ? undefined : true}
          aria-describedby={describedBy("name", shown.name)}
        />
        <FieldDescription id={`${id}-name-help`}>{t("search.nameHelp")}</FieldDescription>
        <ErrorLine id={`${id}-name-error`} error={shown.name} />
      </Field>
      <DeviceField
        id={id}
        value={device}
        onChange={(next) => setValues({ ...values, device: next })}
        devices={devices}
        error={shown.device}
        describedBy={describedBy("device", shown.device)}
      />
      <Field>
        <FieldLabel htmlFor={`${id}-type`}>{t("search.type")}</FieldLabel>
        <Input
          id={`${id}-type`}
          value={type}
          onChange={(event) => setValues({ ...values, type: event.target.value })}
          placeholder="A"
          autoComplete="off"
          spellCheck={false}
          className="font-mono"
          aria-describedby={`${id}-type-help`}
        />
        <FieldDescription id={`${id}-type-help`}>{t("search.typeHelp")}</FieldDescription>
      </Field>
      {/* The label of a field is about 1.75rem high, so the button lines up with the inputs. */}
      <Button type="submit" aria-disabled={busy || undefined} className="aria-disabled:opacity-50 sm:mt-7">
        {t("search.submit")}
      </Button>
    </form>
  )
}

// The error of a field, with a name of the error in the mono face.
function ErrorLine({ id, error }: { id: string; error: Phrase | undefined }) {
  if (error === undefined) return null
  return (
    <FieldError id={id}>
      <Line line={error} />
    </FieldError>
  )
}

// The text of the device field, and the device that the user picked from the list, or null for
// a typed text. A key that the user types drops the pick.
type DeviceText = { text: string; picked: string | null }

// closed is an account that cannot see the devices.
type Devices = { names: string[] | null; failed: boolean; closed: boolean }

type DeviceFieldProps = {
  id: string
  value: DeviceText
  onChange: (value: DeviceText) => void
  devices: Devices
  error: Phrase | undefined
  describedBy: string
}

// An address, or a device of GET /api/clients by its name, in the combobox of shadcn, as the
// device filter of the query log is. The list shows each name in the mono face, and `default` as
// "Every other device". While the devices read, the list is empty and the field takes an address.
function DeviceField({ id, value, onChange, devices, error, describedBy }: DeviceFieldProps) {
  const { t } = useTranslation()
  const groups = useMemo(() => [{ value: "devices", items: devices.names ?? [] }], [devices.names])
  const invalid = error !== undefined
  return (
    <Field data-invalid={invalid ? true : undefined}>
      <FieldLabel htmlFor={`${id}-device`}>{t("search.device")}</FieldLabel>
      <Combobox
        items={groups}
        value={null}
        // The list shows default, and filters it, by its words.
        itemToStringLabel={(name: string) => (name === DEFAULT ? t("search.everyOther") : name)}
        onValueChange={(picked: string | null) => {
          if (picked !== null) onChange({ text: picked === DEFAULT ? t("search.everyOther") : picked, picked })
        }}
        inputValue={value.text}
        onInputValueChange={(text, details) => {
          // A pick sets the text above. A close of the list puts back the empty text of the value,
          // which would drop a typed address, so only a typed key counts here.
          if (details.reason === "input-change") onChange({ text, picked: null })
        }}
      >
        <ComboboxInput
          id={`${id}-device`}
          placeholder={t("search.devicePlaceholder")}
          autoComplete="off"
          spellCheck={false}
          // A name and an address are in the mono face, and the words of "Every other device" and
          // of the placeholder are not.
          className={`w-full placeholder:font-sans ${value.picked === DEFAULT ? "" : "font-mono"}`}
          aria-invalid={invalid ? true : undefined}
          aria-describedby={describedBy}
          showTrigger={false}
        >
          {/* The arrow of the shadcn file has no name, so the field puts its own, as the device
              filter of the query log does. */}
          <InputGroupAddon align="inline-end" className="-ml-2">
            <InputGroupButton
              size="icon-xs"
              variant="ghost"
              render={<ComboboxTrigger />}
              aria-label={t("search.devices.open")}
              className="data-pressed:bg-transparent"
            />
          </InputGroupAddon>
        </ComboboxInput>
        <ComboboxContent>
          <ComboboxEmpty>
            {t(
              devices.closed ? "feedback.closedList" : devices.failed ? "search.devices.unread" : "search.devices.none",
            )}
          </ComboboxEmpty>
          <ComboboxList>
            {(group: { value: string; items: string[] }) => (
              <ComboboxGroup key={group.value} items={group.items}>
                <ComboboxLabel>{t("search.devices.label")}</ComboboxLabel>
                <ComboboxCollection>
                  {(name: string) => (
                    <ComboboxItem key={name} value={name} className={name === DEFAULT ? undefined : "font-mono"}>
                      {name === DEFAULT ? t("search.everyOther") : name}
                    </ComboboxItem>
                  )}
                </ComboboxCollection>
              </ComboboxGroup>
            )}
          </ComboboxList>
        </ComboboxContent>
      </Combobox>
      <FieldDescription id={`${id}-device-help`}>{t("search.deviceHelp")}</FieldDescription>
      <ErrorLine id={`${id}-device-error`} error={error} />
    </Field>
  )
}

// The names of the devices of GET /api/clients, with `default` last, or null while they read and
// after a failed read. Then the field takes an address only.
function useDevices(): Devices {
  const seesDevices = useCan("clients", "view")
  const query = useQuery({ ...devicesQuery(), enabled: seesDevices })
  const names = useMemo(() => {
    if (query.data === undefined) return null
    const own = query.data.clients.map((client) => client.name).filter((name) => name !== DEFAULT)
    return [...own, DEFAULT]
  }, [query.data])
  return { names, failed: query.isError && names === null, closed: !seesDevices }
}
