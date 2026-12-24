import { RiAddLine, RiCloseLine } from "@remixicon/react"
import { useEffect, useRef } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { MAX_SERVERS, type ServerRow, withMoreServers, withoutServer, withServerRow } from "@/features/zones/add"
import type { ServerPart } from "@/features/zones/outcome"
import { insideZone, oneLabel } from "@/features/zones/view"

type StubServersProps = {
  // The apex of the zone, which tells a server inside the zone.
  apex: string
  servers: readonly ServerRow[]
  onServers: (servers: ServerRow[]) => void
  // The id prefix of the fields, so the dialog can move the focus to the
  // Addresses field of a row that it refuses.
  idPrefix: string
  // The row that the dialog refused for want of an address, or null.
  missing: number | null
  // The row whose name or address the server refused, with its words.
  refusal?: ServerRefusal | null
}

export type ServerRefusal = { row: number; part: ServerPart; text: string }

// The id of the Name field of a row.
export function serverNameIdOf(idPrefix: string, index: number): string {
  return `${idPrefix}-name-${index}`
}

// The id of the Addresses field of a row.
export function addressesIdOf(idPrefix: string, index: number): string {
  return `${idPrefix}-addresses-${index}`
}

// The id of the field that a refusal of a server names.
export function refusedIdOf(idPrefix: string, { row, part }: Omit<ServerRefusal, "text">): string {
  return part === "name" ? serverNameIdOf(idPrefix, row) : addressesIdOf(idPrefix, row)
}

// The rows of the servers of a static stub. A row has a Name, and Addresses
// where the name is inside the zone. After an add or a remove, the focus goes
// to a Name field, so a keyboard user does not lose the place.
export function StubServers({ apex, servers, onServers, idPrefix, missing, refusal = null }: StubServersProps) {
  const { t } = useTranslation()
  const focusRow = useRef<number | null>(null)
  useEffect(() => {
    if (focusRow.current === null) return
    document.getElementById(serverNameIdOf(idPrefix, focusRow.current))?.focus()
    focusRow.current = null
  }, [servers.length, idPrefix])

  return (
    <div className="flex flex-col gap-4">
      {servers.map((row, index) => {
        const number = index + 1
        const inside = insideZone(row.name, apex)
        const suggestion = oneLabel(row.name, apex)
        const nameId = serverNameIdOf(idPrefix, index)
        const addressesId = addressesIdOf(idPrefix, index)
        const refusedPart = refusal?.row === index ? refusal : null
        const nameError = refusedPart?.part === "name" ? refusedPart.text : null
        const addressesError =
          missing === index
            ? t("zones.stub.needsAddress", { name: row.name.trim() })
            : refusedPart?.part === "addresses"
              ? refusedPart.text
              : null
        const nameHelp = [
          `${nameId}-help`,
          suggestion === null ? "" : `${nameId}-hint`,
          nameError === null ? "" : `${nameId}-error`,
        ]
        return (
          <div key={index} role="group" aria-labelledby={`${nameId}-label`} className="flex flex-col gap-3">
            <Field data-invalid={nameError === null ? undefined : true}>
              <FieldLabel id={`${nameId}-label`} htmlFor={nameId}>
                {t("zones.stub.server", { number })}
              </FieldLabel>
              <div className="flex items-center gap-2">
                <Input
                  id={nameId}
                  value={row.name}
                  onChange={(event) => onServers(withServerRow(servers, index, { name: event.target.value }))}
                  autoComplete="off"
                  spellCheck={false}
                  aria-invalid={nameError === null ? undefined : true}
                  aria-describedby={nameHelp.filter(Boolean).join(" ")}
                />
                {servers.length > 1 ? (
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon"
                    aria-label={t("zones.stub.removeServer", { number })}
                    onClick={() => {
                      focusRow.current = Math.min(index, servers.length - 2)
                      onServers(withoutServer(servers, index))
                    }}
                  >
                    <RiCloseLine aria-hidden />
                  </Button>
                ) : null}
              </div>
              <FieldDescription id={`${nameId}-help`}>{t("zones.stub.serverHelp")}</FieldDescription>
              {suggestion === null ? null : (
                <p id={`${nameId}-hint`} className="text-ochre text-sm">
                  {t("zones.stub.oneLabel", { name: row.name.trim(), inside: suggestion })}
                </p>
              )}
              {nameError === null ? null : <FieldError id={`${nameId}-error`}>{nameError}</FieldError>}
            </Field>
            {inside ? (
              <Field data-invalid={addressesError === null ? undefined : true}>
                <FieldLabel htmlFor={addressesId}>{t("zones.stub.serverAddresses")}</FieldLabel>
                <Textarea
                  id={addressesId}
                  value={row.addresses}
                  onChange={(event) => onServers(withServerRow(servers, index, { addresses: event.target.value }))}
                  rows={2}
                  spellCheck={false}
                  autoComplete="off"
                  className="font-mono"
                  aria-invalid={addressesError === null ? undefined : true}
                  aria-describedby={`${addressesId}-help${addressesError === null ? "" : ` ${addressesId}-error`}`}
                />
                <FieldDescription id={`${addressesId}-help`}>{t("zones.stub.addressesHelp")}</FieldDescription>
                {addressesError === null ? null : <FieldError id={`${addressesId}-error`}>{addressesError}</FieldError>}
              </Field>
            ) : null}
          </div>
        )
      })}
      {servers.length < MAX_SERVERS ? (
        <Button
          type="button"
          variant="outline"
          className="self-start"
          onClick={() => {
            focusRow.current = servers.length
            onServers(withMoreServers(servers))
          }}
        >
          <RiAddLine aria-hidden data-icon="inline-start" />
          {t("zones.stub.addServer")}
        </Button>
      ) : null}
    </div>
  )
}
