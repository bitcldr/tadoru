import { useNavigate } from "@tanstack/react-router"
import { useId } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { RangeControl } from "@/components/polling/range-control"
import { FieldLabel } from "@/components/ui/field"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import {
  SERVER_LOG_LEVELS,
  SERVER_LOG_RANGES,
  type ServerLogFilters,
  serverLogHref,
} from "@/lib/polling/server-log-filters"

// The filters of the server log: the time range, the level, and the line that says what the ring
// holds (docs/07-parity/05-server-log.md, "The filters"). The server filters the lines, and the
// page never filters the loaded lines (ADR-015.2). Each filter lives in the query string, so a pick
// mounts a new panel.
// `pollPlace` gets the place at the end of the row of the level, where the page puts its poll bar.
export function Filters({
  filters,
  pollPlace,
}: {
  filters: ServerLogFilters
  pollPlace: (node: HTMLDivElement | null) => void
}) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const levelId = useId()
  const givesId = useId()
  return (
    <div className="flex flex-col gap-4">
      <RangeControl
        label={t("serverLog.range.label")}
        ranges={SERVER_LOG_RANGES}
        current={filters.range}
        target={(range) => serverLogHref({ ...filters, range })}
        text={(range) => t(`serverLog.range.${range}`)}
      />
      <div className="flex flex-col gap-2">
        <FieldLabel htmlFor={levelId}>{t("serverLog.level.label")}</FieldLabel>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <NativeSelect
            id={levelId}
            className="w-40"
            value={filters.level}
            aria-describedby={givesId}
            onChange={(event) => {
              const level = SERVER_LOG_LEVELS.find((each) => each === event.target.value)
              if (level !== undefined) void navigate({ ...serverLogHref({ ...filters, level }), resetScroll: false })
            }}
          >
            {SERVER_LOG_LEVELS.map((level) => (
              <NativeSelectOption key={level} value={level}>
                {t(`serverLog.level.${level}`)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
          <p id={givesId} className="text-muted-foreground text-sm">
            {t(`serverLog.gives.${filters.level}`)}
          </p>
          {/* The poll bar, at the end of the row, in the height of the select. */}
          <div ref={pollPlace} className="ml-auto flex min-h-8 items-center empty:hidden" />
        </div>
        <p className="text-muted-foreground max-w-prose text-sm">
          {t("serverLog.kept")}{" "}
          <NavLink to="/settings/node/" search={{ setting: "log_level" }} className="underline underline-offset-4">
            {t("serverLog.keptLink")}
          </NavLink>
        </p>
      </div>
    </div>
  )
}
