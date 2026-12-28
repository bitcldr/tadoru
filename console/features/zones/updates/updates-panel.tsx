import { useState } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { PanelSection } from "@/components/feedback/states"
import { FormDrawer } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { useZoneRights } from "@/hooks/use-zone-rights"
import type { ZoneRow } from "@/lib/api/zones"
import { withoutFinalDot } from "@/lib/record-line"
import { transfersEdit } from "@/features/zones/transfers/transfers"
import { type UpdatesView, updatesView } from "@/features/zones/updates/updates"
import { canEditUpdates, type UpdatesBody, type UpdatesStep, updatesStep } from "@/features/zones/updates/updates-edit"
import { type UpdatesBase, UpdatesForm } from "@/features/zones/updates/updates-form"
import { AgingDetails, RuleDetails } from "@/features/zones/updates/updates-parts"
import { useThawFocus } from "@/features/zones/use-thaw-focus"
import { useZoneSettingsSave } from "@/features/zones/use-zone-settings-save"

// The panel "Dynamic updates" of a primary zone: who can change its records with an update, one
// block for each rule, and its aging. Each account that sees the zone reads it. One that can change the settings gets "Edit", as
// in the panel "Transfers and NOTIFY", but not over rules that the console cannot read whole.
export function UpdatesPanel({ zone, tag }: { zone: ZoneRow; tag: string | undefined }) {
  const view = updatesView(zone)
  return view === null ? null : <Panel zone={zone} tag={tag} view={view} />
}

function Panel({ zone, tag, view }: { zone: ZoneRow; tag: string | undefined; view: UpdatesView }) {
  const { t } = useTranslation()
  const edit = transfersEdit(zone, useZoneRights(zone.name))
  const { update } = zone
  // The read that the open form started from. The form outlives a read that has none.
  const [first, setFirst] = useState<UpdatesBase | null>(null)
  const [open, setOpen] = useState(false)
  const name = withoutFinalDot(zone.name)
  const save = useZoneSettingsSave<UpdatesBody, UpdatesStep>({ id: zone.id, name, open, step: updatesStep })
  const { thaw, editButton, focusThaw, finalFocus } = useThawFocus(edit)
  return (
    <PanelSection
      title={<CodeTip info={t("zones.updates.titleInfo")}>{t("zones.updates.title")}</CodeTip>}
      aside={
        edit === "thawFirst" ? (
          <p ref={thaw} tabIndex={-1} className="text-muted-foreground outline-none">
            {t("zones.thawFirst")}
          </p>
        ) : edit === "edit" && canEditUpdates(update) ? (
          <Button
            ref={editButton}
            size="sm"
            variant="outline"
            onClick={() => {
              setFirst({ update, tag })
              setOpen(true)
            }}
          >
            {t("zones.edit.edit")}
          </Button>
        ) : null
      }
      className="gap-4 text-sm"
    >
      {view.kind === "unread" ? (
        <p role="alert" className="text-crimson">
          {t("zones.updates.unread")}
        </p>
      ) : (
        <Rules {...view} />
      )}
      {edit !== "none" && !canEditUpdates(update) ? (
        <p className="text-muted-foreground">{t("zones.updates.noEdit")}</p>
      ) : null}
      {/* The drawer stays while a read freezes the zone or gives no rules, so the form says what it can do. */}
      {edit !== "none" ? (
        <FormDrawer
          open={open}
          title={t("zones.updates.editTitle", { name })}
          onClose={() => setOpen(false)}
          onClosed={() => {
            if (edit === "thawFirst") focusThaw()
          }}
          finalFocus={finalFocus}
        >
          {first === null ? null : (
            <UpdatesForm
              id={zone.id}
              open={open}
              onClose={() => setOpen(false)}
              zoneName={zone.name}
              first={first}
              read={update}
              tag={tag}
              frozen={edit === "thawFirst"}
              saving={save.saving}
              requests={save.requests}
              onSave={save.save}
            />
          )}
        </FormDrawer>
      ) : null}
    </PanelSection>
  )
}

function Rules({ rules, aging, more }: Extract<UpdatesView, { kind: "read" }>) {
  const { t } = useTranslation()
  return (
    <>
      {more ? <p className="text-ochre">{t("zones.updates.moreParts")}</p> : null}
      {rules.length === 0 ? (
        more ? null : (
          <p>{t("zones.updates.noRule")}</p>
        )
      ) : (
        <ul className="divide-y rounded-lg border">
          {rules.map((rule, index) => (
            <li key={index} className="flex flex-col gap-2 px-3 py-2">
              <h3 className="font-semibold">{t("zones.updates.rule", { number: index + 1 })}</h3>
              <RuleDetails rule={rule} />
            </li>
          ))}
        </ul>
      )}
      <AgingDetails aging={aging} />
    </>
  )
}
