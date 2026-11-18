import { RiAddLine } from "@remixicon/react"
import { useQuery } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { type FormEvent, useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { Failure, Loading } from "@/components/feedback/states"
import { ChoiceBox } from "@/components/forms/choice-box"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { NavLink } from "@/components/nav/link"
import { LabeledRecord } from "@/components/records/labeled-record"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field"
import { useRecordsHandoff } from "@/contexts/records-handoff"
import { useSession } from "@/contexts/session"
import type { DnsClientMessage } from "@/lib/api/dns-client"
import { zonesQuery } from "@/lib/api/zones"
import { textOf } from "@/lib/phrase"
import { zoneName } from "@/lib/record-line"
import {
  type Pickable,
  pickedLines,
  pickErrors,
  type PickErrors,
  picksOf,
  zoneChoices,
  zoneFor,
} from "@/features/dns-client/zone-pick"

// "Add to a zone", in the heading of "Records" (docs/07-parity/04-tools.md, "Add to a zone"). The
// drawer hands the picked lines to the page of the zone, where the user reviews and saves them
// (ADR-080). It holds no change that a close loses, so Cancel closes it at once.
export function AddToZone({ message }: { message: DnsClientMessage }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  // Each open starts a new form.
  const [opens, setOpens] = useState(0)
  return (
    <>
      <Button
        type="button"
        size="sm"
        variant="outline"
        onClick={() => {
          setOpens((now) => now + 1)
          setOpen(true)
        }}
      >
        <RiAddLine aria-hidden="true" />
        {t("dnsClient.add.open")}
      </Button>
      <FormDrawer
        open={open}
        title={t("dnsClient.add.title")}
        description={t("dnsClient.add.intro")}
        onClose={() => setOpen(false)}
      >
        <AddForm key={opens} message={message} />
      </FormDrawer>
    </>
  )
}

function AddForm({ message }: { message: DnsClientMessage }) {
  const { t } = useTranslation()
  const id = useId()
  const navigate = useNavigate()
  const { give } = useRecordsHandoff()
  const role = useSession()?.identity.role ?? null
  const zones = useQuery(zonesQuery())
  const [picks] = useState(() => picksOf(message))
  const [picked, setPicked] = useState<ReadonlySet<string>>(() => new Set(picks.start))
  // The zone that the user chose. Until then, the field follows the picked names.
  const [chosen, setChosen] = useState<string | null>(null)
  const [errors, setErrors] = useState<PickErrors | null>(null)
  const choices = zones.data === undefined ? [] : zoneChoices(zones.data.data, role)
  const names = picks.records.filter((record) => picked.has(record.id)).map((record) => record.parts.owner)
  const zone = chosen ?? zoneFor(names, choices)?.id ?? null
  const lines = pickedLines(picks.records, picked)

  function toggle(record: Pickable, on: boolean) {
    const next = new Set(picked)
    if (on) next.add(record.id)
    else next.delete(record.id)
    setPicked(next)
  }

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const refused = pickErrors(lines.length, zone)
    setErrors(refused)
    if (refused !== null || zone === null) return
    give({ zone, lines })
    void navigate({ to: "/zones/$id/", params: { id: zone } })
  }

  const ready = zones.data !== undefined && choices.length > 0
  return (
    <form onSubmit={onSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <FieldSet className="gap-3" aria-describedby={errors?.records ? `${id}-records-error` : undefined}>
          <FieldLegend variant="label">{t("dnsClient.add.records")}</FieldLegend>
          {picks.records.map((record) => (
            <div key={record.id} className="flex min-w-0 items-start gap-3">
              {/* The line holds the tips of TTL and of the type, which are buttons, so it is not a
                  label: a click on a tip opens it and leaves the box alone. */}
              <Checkbox
                id={`${id}-${record.id}`}
                checked={picked.has(record.id)}
                onCheckedChange={(on) => toggle(record, on === true)}
                aria-labelledby={`${id}-${record.id}-line`}
                className="mt-0.5"
              />
              <div id={`${id}-${record.id}-line`} className="min-w-0">
                <LabeledRecord record={record.parts} ttlInfo={t("dnsClient.ttlInfo")} className="text-sm" />
              </div>
            </div>
          ))}
          {errors?.records ? <FieldError id={`${id}-records-error`}>{textOf(errors.records, t)}</FieldError> : null}
        </FieldSet>
        <div className="flex flex-col gap-2">
          <FieldLabel htmlFor={`${id}-zone`}>{t("dnsClient.add.zone")}</FieldLabel>
          {zones.error !== null ? (
            <Failure problem={zones.error} onRetry={() => void zones.refetch()} busy={zones.isFetching} />
          ) : zones.data === undefined ? (
            <Loading rows={1} className="h-9" />
          ) : choices.length === 0 ? (
            <p id={`${id}-zone`} className="text-sm">
              {t("dnsClient.add.noZone")}{" "}
              <NavLink to="/zones/" className="underline underline-offset-4">
                {t("dnsClient.add.zones")}
              </NavLink>
            </p>
          ) : (
            <>
              <ChoiceBox
                id={`${id}-zone`}
                value={zone ?? ""}
                choices={choices.map((each) => ({ value: each.id, label: zoneName(each.name) }))}
                onValueChange={setChosen}
                placeholder={t("dnsClient.add.pickZone")}
                className="w-full"
                aria-invalid={errors?.zone ? true : undefined}
                aria-describedby={`${id}-zone-help${errors?.zone ? ` ${id}-zone-error` : ""}`}
              />
              <FieldDescription id={`${id}-zone-help`}>{t("dnsClient.add.zoneHelp")}</FieldDescription>
              {errors?.zone ? <FieldError id={`${id}-zone-error`}>{textOf(errors.zone, t)}</FieldError> : null}
            </>
          )}
        </div>
        {picks.barred.length === 0 ? null : (
          <div className="flex flex-col gap-2">
            <h3 className="text-sm font-semibold">{t("dnsClient.add.notAddable")}</h3>
            <ul className="text-muted-foreground flex flex-col gap-2">
              {picks.barred.map((record) => (
                <li key={record.id} className="flex min-w-0 flex-col gap-0.5">
                  <LabeledRecord record={record.parts} ttlInfo={t("dnsClient.ttlInfo")} className="text-sm" />
                  <span className="text-sm">{textOf(record.reason, t)}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </FormDrawerBody>
      <FormDrawerFooter edited={false}>
        <FormDrawerCancel />
        {ready ? <Button type="submit">{t("dnsClient.add.submit", { count: lines.length })}</Button> : null}
      </FormDrawerFooter>
    </form>
  )
}
