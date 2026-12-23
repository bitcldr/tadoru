import { TextField } from "@/components/forms/text-field"
import type { AddDraft } from "@/features/zones/add"
import { ListField } from "@/features/zones/list-field"
import type { CatalogField, ZoneField } from "@/features/zones/outcome"
import { secondaryFieldId } from "@/features/zones/secondary-source"

type CatalogScopeFieldsProps = {
  draft: AddDraft
  onDraft: (draft: AddDraft) => void
  // The words of the server or of the console under a field of the form, or null.
  error: { field: ZoneField; text: string } | null
  idPrefix: string
}

// The two fields that a new secondary catalog has beside those of a secondary: the names at or
// below which it makes its members, and the most members that it makes.
export function CatalogScopeFields({ draft, onDraft, error, idPrefix }: CatalogScopeFieldsProps) {
  const of = (field: CatalogField) => (error?.field === field ? error.text : null)
  return (
    <>
      <ListField
        id={secondaryFieldId(idPrefix, "memberNames")}
        label="zones.newSecondaryCatalog.memberNames"
        help="zones.newSecondaryCatalog.memberNamesHelp"
        value={draft.memberNames}
        onChange={(memberNames) => onDraft({ ...draft, memberNames })}
        error={of("memberNames")}
      />
      <TextField
        inputId={secondaryFieldId(idPrefix, "maxMembers")}
        label="zones.newSecondaryCatalog.maxMembers"
        help="zones.newSecondaryCatalog.maxMembersHelp"
        value={draft.maxMembers}
        onChange={(maxMembers) => onDraft({ ...draft, maxMembers })}
        autoComplete="off"
        error={of("maxMembers")}
      />
    </>
  )
}
