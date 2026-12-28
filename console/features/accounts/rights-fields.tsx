import { RiCloseLine } from "@remixicon/react"
import { useQuery } from "@tanstack/react-query"
import { useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ChoiceBox } from "@/components/forms/choice-box"
import { FoundRows } from "@/components/tables/found-rows"
import { Button } from "@/components/ui/button"
import { FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field"
import { levelPhrase, sectionPhrase } from "@/features/accounts/group-view"
import {
  NO_LEVEL,
  type RightsDraft,
  sectionLevels,
  type SectionRow,
  withNewZone,
  zoneLevels,
  type ZoneRow,
} from "@/features/accounts/rights-draft"
import { rolePhrase } from "@/features/accounts/view"
import { ZoneBox } from "@/features/accounts/zone-box"
import { zonesQuery } from "@/lib/api/zones"
import { textOf } from "@/lib/phrase"
import { zoneName } from "@/lib/record-line"
import { levelOfRole, plainZone } from "@/lib/session/rights"

// The words under one row: the row is a section, or the id of the row of a zone.
export type RowError = { row: string; text: string }

type FieldsProps = {
  // The prefix of the ids of the rows. The control of a row has the id `${id}-${row}`.
  id: string
  draft: RightsDraft
  // The role of the holder, or null where it gives everything, so a line beside each choice says nothing.
  role: string | null
  error: RowError | null
  onChange: (draft: RightsDraft) => void
}

// The level of each part of the server.
export function PartsField({ id, draft, role, error, onChange }: FieldsProps) {
  const { t } = useTranslation()
  return (
    <FieldSet className="gap-3">
      <FieldLegend variant="label">{t("rights.parts")}</FieldLegend>
      <FieldDescription>{t("rights.partsHelp")}</FieldDescription>
      {draft.sections.map((row) => {
        const given = role === null ? null : levelOfRole(role, row.section)
        return (
          <PartField
            key={row.section}
            id={`${id}-${row.section}`}
            row={row}
            given={
              role === null || given === null
                ? null
                : t("rights.roleGives", {
                    role: textOf(rolePhrase(role), t),
                    level: textOf(levelPhrase(row.section, given), t),
                  })
            }
            error={error?.row === row.section ? error.text : null}
            onLevel={(level) =>
              onChange({
                ...draft,
                sections: draft.sections.map((each) => (each.section === row.section ? { ...each, level } : each)),
              })
            }
          />
        )
      })}
    </FieldSet>
  )
}

// The parts whose lines name zones, so a right on them shows more than its name says.
const NAMES_ZONES: ReadonlySet<string> = new Set(["queries", "logs"])

type PartFieldProps = {
  id: string
  row: SectionRow
  // What the role gives already.
  given: string | null
  error: string | null
  onLevel: (level: string) => void
}

function PartField({ id, row, given, error, onLevel }: PartFieldProps) {
  const { t } = useTranslation()
  const help = [NAMES_ZONES.has(row.section) ? t("rights.namesZones") : null, given].filter((text) => text !== null)
  const describedBy = [help.length > 0 ? `${id}-help` : "", error === null ? "" : `${id}-error`]
  return (
    <div className="flex items-start justify-between gap-3">
      <div className="flex min-w-0 flex-col gap-0.5 pt-1.5">
        <FieldLabel htmlFor={id}>{textOf(sectionPhrase(row.section), t)}</FieldLabel>
        {help.length > 0 ? <FieldDescription id={`${id}-help`}>{help.join(" ")}</FieldDescription> : null}
        {error === null ? null : <FieldError id={`${id}-error`}>{error}</FieldError>}
      </div>
      <ChoiceBox
        id={id}
        className="w-44 shrink-0"
        value={row.level}
        choices={sectionLevels(row).map((level) => ({
          value: level,
          label: level === NO_LEVEL ? t("rights.nothing") : textOf(levelPhrase(row.section, level), t),
        }))}
        onValueChange={onLevel}
        aria-invalid={error === null ? undefined : true}
        aria-describedby={describedBy.filter(Boolean).join(" ") || undefined}
      />
    </div>
  )
}

// A longer list has a search and pages.
const SHORT_LIST = 25

// The rights on single zones. The zones that the server has come first, and each new row follows them, in
// sight whatever the search says.
export function ZonesField({ id, draft, role, error, onChange }: FieldsProps) {
  const { t } = useTranslation()
  const zones = useQuery(zonesQuery())
  const names = useMemo(() => zones.data?.data.map(({ name }) => zoneName(name)), [zones.data])
  const known = useMemo(() => (names === undefined ? null : new Set(names.map(plainZone))), [names])
  // Where the focus goes after the next render: the name of a new row, or what follows a removed one.
  const focus = useRef<string | null>(null)
  const addId = `${id}-add`
  useEffect(() => {
    if (focus.current === null) return
    const target = document.getElementById(focus.current) ?? document.getElementById(addId)
    focus.current = null
    target?.focus()
  }, [draft.zones.length, addId])

  const given = role === null ? null : levelOfRole(role, "zones")
  const old = draft.zones.filter((row) => !row.fresh)
  const fresh = draft.zones.filter((row) => row.fresh)
  // The search stays while the form is open once it was there, with its text.
  const [searched, setSearched] = useState(old.length > SHORT_LIST)
  if (!searched && old.length > SHORT_LIST) setSearched(true)

  // `next` is the row that takes the focus of a removed one, or undefined where none is left.
  function remove(row: ZoneRow, next: ZoneRow | undefined) {
    focus.current = next === undefined ? addId : `${id}-${next.id}-remove`
    onChange({ ...draft, zones: draft.zones.filter((each) => each.id !== row.id) })
  }
  const list = {
    id,
    names: names ?? [],
    known,
    error,
    onRow: (row: ZoneRow) =>
      onChange({ ...draft, zones: draft.zones.map((each) => (each.id === row.id ? row : each)) }),
    onRemove: remove,
  }
  return (
    <FieldSet className="gap-3">
      <FieldLegend variant="label">{t("rights.zones")}</FieldLegend>
      <FieldDescription>{t("rights.zonesHelp")}</FieldDescription>
      {role === null || given === null ? null : (
        <FieldDescription>
          {t("rights.roleGivesZones", {
            role: textOf(rolePhrase(role), t),
            level: textOf(levelPhrase(null, given), t),
          })}
        </FieldDescription>
      )}
      {draft.zones.length === 0 ? <p className="text-muted-foreground text-sm">{t("rights.noZones")}</p> : null}
      {searched ? (
        <FoundRows
          rows={old}
          mono
          texts={({ zone }) => [zone]}
          words={{
            find: t("rights.findZone"),
            pages: t("rights.zonePages"),
            found: (count) => t("rights.zonesFound", { count }),
          }}
        >
          {(rows) => <ZoneRows {...list} rows={rows} />}
        </FoundRows>
      ) : old.length > 0 ? (
        <ZoneRows {...list} rows={old} />
      ) : null}
      {fresh.length > 0 ? <ZoneRows {...list} rows={fresh} /> : null}
      <div>
        <Button
          id={addId}
          type="button"
          variant="outline"
          size="sm"
          onClick={() => {
            focus.current = `${id}-new-${draft.made}`
            onChange(withNewZone(draft))
          }}
        >
          {t("rights.addZone")}
        </Button>
      </div>
    </FieldSet>
  )
}

type ZoneRowsProps = {
  id: string
  rows: readonly ZoneRow[]
  names: readonly string[]
  // The names in one spelling, or null while the console does not know the zones.
  known: ReadonlySet<string> | null
  error: RowError | null
  onRow: (row: ZoneRow) => void
  onRemove: (row: ZoneRow, next: ZoneRow | undefined) => void
}

function ZoneRows({ id, rows, names, known, error, onRow, onRemove }: ZoneRowsProps) {
  return (
    <ul className="flex flex-col gap-3">
      {rows.map((row, index) => (
        <ZoneField
          key={row.id}
          id={`${id}-${row.id}`}
          row={row}
          zones={names}
          known={row.zone.trim() === "" || known === null || known.has(plainZone(row.zone.trim()))}
          error={error?.row === row.id ? error.text : null}
          onChange={(part) => onRow({ ...row, ...part })}
          onRemove={() => onRemove(row, rows[index + 1] ?? rows[index - 1])}
        />
      ))}
    </ul>
  )
}

type ZoneFieldProps = {
  id: string
  row: ZoneRow
  // The names that the field of a new row suggests.
  zones: readonly string[]
  // False where no zone has this name now.
  known: boolean
  error: string | null
  onChange: (part: { zone?: string; level?: string }) => void
  onRemove: () => void
}

function ZoneField({ id, row, zones, known, error, onChange, onRemove }: ZoneFieldProps) {
  const { t } = useTranslation()
  const zone = row.zone.trim() === "" ? t("rights.newZone") : zoneName(row.zone.trim())
  const describedBy = [known ? "" : `${id}-help`, error === null ? "" : `${id}-error`].filter(Boolean).join(" ")
  // The one control that a refusal of the row points at: the name of a new row, or else the level.
  const [invalid, notes] = [error === null ? undefined : (true as const), describedBy || undefined]
  return (
    <li className="flex flex-col gap-1">
      {/* On a phone, the name takes the first line. */}
      <div className="flex flex-wrap items-center gap-2 md:flex-nowrap">
        <div className="min-w-0 flex-1 max-md:basis-full">
          {row.fresh ? (
            <ZoneBox
              id={id}
              value={row.zone}
              onChange={(text) => onChange({ zone: text })}
              zones={zones}
              invalid={invalid}
              describedBy={notes}
            />
          ) : (
            <span className="font-mono text-sm wrap-anywhere">{zone}</span>
          )}
        </div>
        <ChoiceBox
          id={row.fresh ? undefined : id}
          className="w-44 shrink-0 max-md:flex-1"
          aria-label={t("rights.levelOf", { zone })}
          value={row.level}
          choices={zoneLevels(row).map((level) => ({ value: level, label: textOf(levelPhrase(null, level), t) }))}
          onValueChange={(level) => onChange({ level })}
          aria-invalid={row.fresh ? undefined : invalid}
          aria-describedby={row.fresh ? undefined : notes}
        />
        <Button
          id={`${id}-remove`}
          type="button"
          variant="ghost"
          size="icon"
          aria-label={t("rights.remove", { zone })}
          onClick={onRemove}
        >
          <RiCloseLine aria-hidden="true" />
        </Button>
      </div>
      {known ? null : <FieldDescription id={`${id}-help`}>{t("rights.noSuchZone")}</FieldDescription>}
      {error === null ? null : <FieldError id={`${id}-error`}>{error}</FieldError>}
    </li>
  )
}
