import { useTranslation } from "react-i18next"

import { PhoneLabel } from "@/components/tables/phone-label"
import { STATE_CLASS } from "@/features/zones/state-class"
import { textOf } from "@/lib/phrase"
import type { AnameLine } from "@/features/zones/stub"

const DASH = "–"

// The ANAME records of a zone: the owner, the state, and the two times. A
// time that is absent shows a dash. On a phone the header goes and each row
// stacks in two lines: the name and the state, then the two times with their
// labels, so the table never scrolls sideways.
export function AnameTable({ lines }: { lines: readonly AnameLine[] }) {
  const { t } = useTranslation()
  return (
    <section className="flex flex-col gap-2">
      <h2 className="text-base font-semibold">{t("zones.aname.title")}</h2>
      <div className="rounded-lg border">
        <table className="w-full text-sm">
          <thead className="text-muted-foreground text-left max-md:sr-only">
            <tr className="h-10 border-b">
              <th scope="col" className="px-3 font-medium">
                {t("zones.aname.owner")}
              </th>
              <th scope="col" className="px-3 font-medium">
                {t("zones.aname.state")}
              </th>
              <th scope="col" className="px-3 font-medium whitespace-nowrap">
                {t("zones.aname.checked")}
              </th>
              <th scope="col" className="px-3 font-medium whitespace-nowrap">
                {t("zones.aname.succeeded")}
              </th>
            </tr>
          </thead>
          <tbody>
            {lines.map((line, index) => (
              <tr
                key={index}
                className="border-b last:border-b-0 max-md:grid max-md:grid-cols-2 max-md:gap-x-3 max-md:gap-y-1 max-md:px-3 max-md:py-2"
              >
                <td className="px-3 py-2 font-mono font-medium wrap-anywhere max-md:min-w-0 max-md:p-0">
                  {line.owner}
                </td>
                <td className="px-3 py-2 font-medium whitespace-nowrap max-md:p-0 max-md:text-right">
                  <span className={line.state.color === null ? "text-muted-foreground" : STATE_CLASS[line.state.color]}>
                    {textOf(line.state.word, t)}
                  </span>
                </td>
                <Time value={line.checked}>
                  <PhoneLabel text={t("zones.aname.checked")} hidden />
                </Time>
                <Time value={line.succeeded}>
                  <PhoneLabel text={t("zones.aname.succeeded")} hidden />
                </Time>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

// A time. On a phone it carries its label above it, because the header is
// gone. The header stays for a screen reader, so the label is hidden from it.
function Time({ value, children }: { value: string | null; children: React.ReactNode }) {
  return (
    <td className="px-3 py-2 font-mono whitespace-nowrap tabular-nums max-md:flex max-md:flex-col max-md:p-0 max-md:text-xs">
      {children}
      {value ?? DASH}
    </td>
  )
}
