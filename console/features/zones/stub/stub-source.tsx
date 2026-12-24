import { useId } from "react"
import { useTranslation } from "react-i18next"

import { Field, FieldDescription, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Textarea } from "@/components/ui/textarea"
import { type ServerRefusal, StubServers } from "@/features/zones/stub/stub-servers"
import type { AddDraft, StubSourceKind } from "@/features/zones/add"

const SOURCES: { value: StubSourceKind; label: string; help: string }[] = [
  { value: "learned", label: "zones.stub.learned", help: "zones.stub.learnedHelp" },
  { value: "listed", label: "zones.stub.listed", help: "zones.stub.listedHelp" },
]

type StubSourceProps = {
  draft: AddDraft
  onDraft: (draft: AddDraft) => void
  // The row of the servers that the dialog refused for want of an address.
  missing: number | null
  // The row of the servers whose name or address the server refused, with its words.
  refusal?: ServerRefusal | null
  idPrefix: string
}

// The fields of a new stub: the choice of Source, and the fields of the
// chosen source. The other source keeps its text, but the body leaves it out.
export function StubSource({ draft, onDraft, missing, refusal, idPrefix }: StubSourceProps) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <>
      <FieldSet>
        <FieldLegend id={`${id}-source`} variant="label">
          {t("zones.stub.source")}
        </FieldLegend>
        <RadioGroup
          aria-labelledby={`${id}-source`}
          value={draft.source}
          onValueChange={(next) => onDraft({ ...draft, source: next === "listed" ? "listed" : "learned" })}
          className="gap-3"
        >
          {SOURCES.map((source) => (
            <div key={source.value} className="flex flex-col gap-1">
              <Label>
                <RadioGroupItem value={source.value} aria-describedby={`${id}-${source.value}`} />
                {t(source.label)}
              </Label>
              <p id={`${id}-${source.value}`} className="text-muted-foreground pl-6 text-sm">
                {t(source.help, { word: t("zones.stub.static") })}
              </p>
            </div>
          ))}
        </RadioGroup>
      </FieldSet>
      {draft.source === "learned" ? (
        <Field>
          <FieldLabel htmlFor={`${id}-primaries`}>{t("zones.stub.primaries")}</FieldLabel>
          <Textarea
            id={`${id}-primaries`}
            value={draft.primaries}
            onChange={(event) => onDraft({ ...draft, primaries: event.target.value })}
            rows={3}
            spellCheck={false}
            autoComplete="off"
            className="font-mono"
            aria-describedby={`${id}-primaries-help`}
          />
          <FieldDescription id={`${id}-primaries-help`}>{t("zones.stub.primariesHelp")}</FieldDescription>
        </Field>
      ) : (
        <StubServers
          apex={draft.name}
          servers={draft.servers}
          onServers={(servers) => onDraft({ ...draft, servers })}
          idPrefix={idPrefix}
          missing={missing}
          refusal={refusal}
        />
      )}
      <p className="text-muted-foreground text-sm">{t("zones.stub.defaults")}</p>
    </>
  )
}
