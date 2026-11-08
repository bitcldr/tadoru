import { RiShieldCrossLine } from "@remixicon/react"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { Button } from "@/components/ui/button"
import { Popover, PopoverContent, PopoverHeader, PopoverTitle, PopoverTrigger } from "@/components/ui/popover"
import type { BlockingChange } from "@/lib/api/blocking"
import { innerPhrase, type Switch } from "@/lib/blocking/switch"

type SettingOffProps = {
  shown: Extract<Switch, { kind: "setting-off" }>
  // The mark of a failed read, or null.
  stale: React.ReactNode
  // True for an operator and an admin, who can turn the switch on.
  writer: boolean
  busy: boolean
  trigger: React.RefObject<HTMLButtonElement | null>
  // Sends the change, and gives true where it worked.
  onChange: (change: BlockingChange) => Promise<boolean>
}

// The setting `enabled = false` of blocking.toml turns blocking off, whatever
// the switch says. The bar shows the shield with a cross in ochre, "Blocking
// off" and "Set in blocking.toml", with no countdown and no timed choice. A
// click opens a popover that says why, with the link to the setting. Where the
// switch is off too, it says until when, and a writer can turn the switch on,
// so blocking runs as soon as the setting turns on. A viewer sees the same
// popover with no button. At 360 px the words are only for screen readers, as
// the words of the switch are. The design is in
// docs/07-parity/03-blocklists.md, "The setting Blocking and the top bar".
export function SwitchSettingOff({ shown, stale, writer, busy, trigger, onChange }: SettingOffProps) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  // True from a click of "Open the setting" until the popover opens again.
  // The settings form then gives the focus to the setting, so the close of
  // the popover does not give it back to the trigger, as the search box does.
  const leaving = useRef(false)
  const onOpenChange = (next: boolean) => {
    if (next) leaving.current = false
    setOpen(next)
  }
  const inner = innerPhrase(shown.inner)
  // Only a switch that is off too gets the button, as the design names.
  const canTurnOn = writer && shown.inner.kind === "off"
  // After the change works, the popover closes, and the focus goes back to
  // its trigger, because the button is gone.
  const turnOn = async () => {
    if (await onChange({ kind: "on" })) setOpen(false)
  }
  return (
    <div className="ml-auto flex items-center gap-1">
      {stale}
      <Popover open={open} onOpenChange={onOpenChange}>
        <PopoverTrigger render={<Button ref={trigger} variant="ghost" size="sm" />}>
          {/* Under 640 px the words are gone, so the icon differs from the
              shield of "on" in its shape too (03-design-system.md, "Color"). */}
          <RiShieldCrossLine aria-hidden="true" className="text-ochre size-4 shrink-0" />
          <span className="text-ochre max-sm:sr-only">{t("blocking.off")}</span>
          <span className="text-muted-foreground text-xs max-sm:sr-only">{t("blocking.settingOff")}</span>
        </PopoverTrigger>
        <PopoverContent
          align="end"
          finalFocus={() => !leaving.current}
          // A popover taller than the screen scrolls inside.
          className="max-h-(--available-height) w-80 max-w-(--available-width) gap-3 overflow-y-auto p-3"
        >
          <PopoverHeader className="flex-row items-center gap-2">
            <RiShieldCrossLine aria-hidden="true" className="text-ochre size-4 shrink-0" />
            <PopoverTitle className="font-semibold">{t("blocking.setting.title")}</PopoverTitle>
          </PopoverHeader>
          <p>{t("blocking.setting.detail")}</p>
          <NavLink
            to="/settings/blocking/"
            search={{ setting: "enabled" }}
            className="self-start underline underline-offset-4"
            onClick={() => {
              leaving.current = true
              setOpen(false)
            }}
          >
            {t("blocking.setting.open")}
          </NavLink>
          {inner ? <p className="tabular-nums">{t(inner.key, inner.values)}</p> : null}
          {canTurnOn ? (
            <Button variant="outline" size="sm" className="self-start" disabled={busy} onClick={() => void turnOn()}>
              {t("blocking.setting.turnInnerOn")}
            </Button>
          ) : null}
        </PopoverContent>
      </Popover>
    </div>
  )
}
