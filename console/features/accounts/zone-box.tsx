import { Autocomplete } from "@base-ui/react/autocomplete"
import { RiArrowDownSLine } from "@remixicon/react"
import { useRef } from "react"
import { useTranslation } from "react-i18next"

import { ITEM, LIST, NOTE, POPUP } from "@/components/forms/suggest-classes"
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from "@/components/ui/input-group"

type ZoneBoxProps = {
  // The id of the input, for the focus of a new row and of a refusal.
  id: string
  value: string
  onChange: (zone: string) => void
  // The names of the zones of the server.
  zones: readonly string[]
  invalid: true | undefined
  describedBy: string | undefined
}

// The name of the zone of a new right: free text, with the zones of the server under it, because a right
// can name a zone that is not there yet.
export function ZoneBox({ id, value, onChange, zones, invalid, describedBy }: ZoneBoxProps) {
  const { t } = useTranslation()
  const anchor = useRef<HTMLDivElement>(null)
  return (
    <Autocomplete.Root items={zones} value={value} onValueChange={onChange}>
      <InputGroup ref={anchor} className="w-full">
        <Autocomplete.Input
          render={<InputGroupInput />}
          id={id}
          aria-label={t("rights.zoneName")}
          placeholder={t("rights.zoneName")}
          autoComplete="off"
          spellCheck={false}
          className="font-mono placeholder:font-sans"
          aria-invalid={invalid}
          aria-describedby={describedBy}
        />
        <InputGroupAddon align="inline-end">
          <Autocomplete.Trigger
            render={<InputGroupButton size="icon-xs" variant="ghost" aria-label={t("rights.openZones")} />}
          >
            <RiArrowDownSLine aria-hidden="true" className="text-muted-foreground size-4" />
          </Autocomplete.Trigger>
        </InputGroupAddon>
      </InputGroup>
      <Autocomplete.Portal>
        <Autocomplete.Positioner anchor={anchor} side="bottom" align="start" sideOffset={6} className="isolate z-50">
          <Autocomplete.Popup className={POPUP}>
            {/* Base UI keeps the root of Empty in the page for a screen reader, so the padding goes on the
                child. */}
            <Autocomplete.Empty>
              <p className={NOTE}>{t("rights.noMatch")}</p>
            </Autocomplete.Empty>
            <Autocomplete.List className={LIST}>
              {(zone: string) => (
                <Autocomplete.Item key={zone} value={zone} className={ITEM}>
                  <span className="font-mono break-all">{zone}</span>
                </Autocomplete.Item>
              )}
            </Autocomplete.List>
          </Autocomplete.Popup>
        </Autocomplete.Positioner>
      </Autocomplete.Portal>
    </Autocomplete.Root>
  )
}
