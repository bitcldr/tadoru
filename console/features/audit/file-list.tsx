import type { ReactNode } from "react"
import { useTranslation } from "react-i18next"

import type { Entry, MadeFile, MadeSetting } from "@/features/audit/made"
import type { ValueText } from "@/features/audit/preview"
import { SettingName } from "@/features/audit/setting-name"
import { Line } from "@/features/audit/what"
import { textOf } from "@/lib/phrase"

// The files that a change touched, each with its settings and their values before and after. The panel of
// a revision and the panel of a row of the audit show them the same way.
export function FileList({ files }: { files: readonly MadeFile[] }) {
  return (
    <ul role="list" className="flex flex-col gap-5">
      {files.map((file) => (
        <File key={file.file} file={file} />
      ))}
    </ul>
  )
}

function File({ file }: { file: MadeFile }) {
  const { t } = useTranslation()
  return (
    <li className="flex flex-col gap-3 wrap-anywhere">
      <span className="text-muted-foreground">
        <Line line={file.line} />
      </span>
      {file.settings && file.settings.length > 0 ? (
        <ul role="list" className="flex flex-col gap-4">
          {file.settings.map((setting) => (
            <Setting key={setting.setting} file={file.file} setting={setting} />
          ))}
        </ul>
      ) : null}
      {file.note ? <p>{textOf(file.note, t)}</p> : null}
    </li>
  )
}

function Setting({ file, setting: { setting, change } }: { file: string; setting: MadeSetting }) {
  const { t } = useTranslation()
  return (
    <li className="flex flex-col gap-1.5">
      <h4 className="font-semibold">
        <SettingName file={file} setting={setting} withKey />
      </h4>
      {change.kind === "note" ? (
        <p className="text-muted-foreground">{textOf(change.note, t)}</p>
      ) : (
        <dl className="grid grid-cols-[4.5rem_minmax(0,1fr)] gap-x-3 gap-y-1.5">
          {change.kind === "values" ? (
            <>
              <Part label={t("revisions.panel.before")}>
                <Value value={change.before} />
              </Part>
              <Part label={t("revisions.panel.after")}>
                <Value value={change.after} />
              </Part>
            </>
          ) : (
            <>
              <Entries label={t("revisions.panel.added")} entries={change.added} />
              <Entries label={t("revisions.panel.removed")} entries={change.removed} />
              {change.changed.length === 0 ? null : (
                <Part label={t("revisions.panel.changed")}>
                  <ul role="list" className="flex flex-col gap-1.5">
                    {change.changed.map((entry) => (
                      <li key={entry.name} className="font-mono text-[0.9em]">
                        {entry.name}
                        <span className="text-muted-foreground block line-through">{entry.before}</span>
                        <span className="block">{entry.after}</span>
                      </li>
                    ))}
                  </ul>
                </Part>
              )}
            </>
          )}
        </dl>
      )}
      {change.kind === "entries" && change.same > 0 ? (
        <p className="text-muted-foreground">{t("revisions.panel.same", { count: change.same })}</p>
      ) : null}
    </li>
  )
}

function Entries({ label, entries }: { label: string; entries: readonly Entry[] }) {
  if (entries.length === 0) return null
  return (
    <Part label={label}>
      <ul role="list" className="flex flex-col gap-1">
        {entries.map((entry, index) => (
          <li key={`${entry.name}-${index}`} className="font-mono text-[0.9em]">
            {entry.name}
            {entry.rest === null ? null : <span className="text-muted-foreground block">{entry.rest}</span>}
          </li>
        ))}
      </ul>
    </Part>
  )
}

function Part({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </>
  )
}

// A value as JSON in the mono face, or "Default" in the face of the text.
export function Value({ value }: { value: ValueText }) {
  const { t } = useTranslation()
  if (typeof value !== "string") return <span>{textOf(value, t)}</span>
  return <span className="font-mono text-[0.9em]">{value}</span>
}
