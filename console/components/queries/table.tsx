"use client"

import { useTranslation } from "react-i18next"

import type { Query } from "@/lib/api/queries"
import { formatClock, formatDateTime, formatDuration } from "@/lib/format"
import { deviceLabel, HIDDEN_KEY, type ResultColor, resultOf, typeName } from "@/lib/queries/rows"

const RESULT_CLASS: Readonly<Record<NonNullable<ResultColor>, string>> = {
  crimson: "text-crimson",
  ochre: "text-ochre",
  pine: "text-pine",
}

// The rows of the query log, newest first. Names and addresses use the mono
// face. The time shows the time of day, and the date on hover.
export function QueryTable({ rows }: { rows: readonly Query[] }) {
  const { t, i18n } = useTranslation()
  return (
    <div className="overflow-x-auto rounded-lg border">
      <table className="w-full text-sm">
        <thead className="text-muted-foreground text-left">
          <tr className="h-10 border-b">
            <th className="px-3 font-medium">{t("queries.time")}</th>
            <th className="px-3 font-medium">{t("queries.device")}</th>
            <th className="px-3 font-medium">{t("queries.name")}</th>
            <th className="px-3 font-medium">{t("queries.type")}</th>
            <th className="px-3 font-medium">{t("queries.resultLabel")}</th>
            <th className="px-3 text-right font-medium">{t("queries.elapsed")}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => {
            const device = deviceLabel(row)
            const result = resultOf(row)
            return (
              // The server sends no id, and rows of one millisecond keep
              // their order, so the place of a row is part of its key.
              <tr key={`${row.at} ${index}`} className="h-10 border-b last:border-b-0">
                <td className="px-3 whitespace-nowrap tabular-nums" title={formatDateTime(row.at)}>
                  {formatClock(row.at)}
                </td>
                <td className="px-3 whitespace-nowrap">
                  {device.kind === "device" ? (
                    <span className="font-mono" title={device.address ?? undefined}>
                      {device.text}
                    </span>
                  ) : (
                    <span className="text-muted-foreground">{t(device.key, device.values)}</span>
                  )}
                </td>
                <td className="px-3 break-all">
                  {row.name === undefined || row.name === null ? (
                    <span className="text-muted-foreground">{t(HIDDEN_KEY)}</span>
                  ) : (
                    <span className="font-mono">{row.name}</span>
                  )}
                </td>
                <td className="px-3 font-mono">{typeName(row.qtype)}</td>
                <td className={`px-3 font-medium whitespace-nowrap ${result.color ? RESULT_CLASS[result.color] : ""}`}>
                  {t(result.key, result.values)}
                </td>
                <td className="px-3 text-right whitespace-nowrap tabular-nums">
                  {formatDuration(row.elapsed_us, i18n.language)}
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
