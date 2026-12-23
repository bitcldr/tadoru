import { TextField } from "@/components/forms/text-field"
import { type AddDraft, ZONEMD_CHOICES } from "@/features/zones/add"
import { ListField } from "@/features/zones/list-field"
import type { CatalogField, SecondaryField, ZoneField } from "@/features/zones/outcome"
import { PrimaryCheckFields } from "@/features/zones/primary-check-fields"
import { WordChoice } from "@/features/zones/word-choice"

type SecondarySourceProps = {
  draft: AddDraft
  onDraft: (draft: AddDraft) => void
  // The words of the server under a field of the form, or null.
  error: { field: ZoneField; text: string } | null
  idPrefix: string
}

// The element that takes the focus after a refusal of a field of a new
// secondary or a new secondary catalog: the field, and for the choice of the ZONEMD check, its words.
export function secondaryFieldId(prefix: string, field: SecondaryField | CatalogField): string {
  return field === "zonemd" ? `${prefix}-zonemd-error` : `${prefix}-${field}`
}

// The fields of a new secondary and of a new secondary catalog: the primaries that it copies the zone from,
// the shared key that signs the requests to them, the ZONEMD check of each copy, and for primaries over TLS or QUIC, their
// pins and the client certificate of this server.
export function SecondarySource({ draft, onDraft, error, idPrefix }: SecondarySourceProps) {
  const of = (field: SecondaryField) => (error?.field === field ? error.text : null)
  return (
    <>
      <ListField
        id={secondaryFieldId(idPrefix, "primaries")}
        label="zones.stub.primaries"
        help="zones.newSecondary.primariesHelp"
        value={draft.primaries}
        onChange={(primaries) => onDraft({ ...draft, primaries })}
        error={of("primaries")}
        rows={3}
      />
      <TextField
        inputId={secondaryFieldId(idPrefix, "primaryKey")}
        label="zones.newSecondary.primaryKey"
        help="zones.newSecondary.primaryKeyHelp"
        value={draft.primaryKey}
        onChange={(primaryKey) => onDraft({ ...draft, primaryKey })}
        autoComplete="off"
        error={of("primaryKey")}
      />
      <WordChoice
        legend="zones.newSecondary.zonemd"
        help="zones.newSecondary.zonemdHelp"
        words="zones.newSecondary.zonemdWord"
        info="zones.newSecondary.zonemdInfo"
        choices={ZONEMD_CHOICES}
        value={draft.zonemd}
        onChange={(zonemd) => onDraft({ ...draft, zonemd })}
        error={of("zonemd")}
        errorId={secondaryFieldId(idPrefix, "zonemd")}
      />
      <PrimaryCheckFields
        value={draft}
        onChange={(change) => onDraft({ ...draft, ...change })}
        pinsError={of("pins")}
        certificateError={of("clientCertificate")}
        pinsId={secondaryFieldId(idPrefix, "pins")}
        certificateId={secondaryFieldId(idPrefix, "clientCertificate")}
      />
    </>
  )
}
