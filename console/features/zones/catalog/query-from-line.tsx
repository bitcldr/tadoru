import { Trans } from "react-i18next"

import type { ZoneRow } from "@/lib/api/zones"
import { queryFromLine } from "@/features/zones/catalog/catalog"

// The line of `query_from` under the panel "Transfers and NOTIFY" of a catalog
// zone: gray, or ochre where the list is empty and no secondary can read the
// catalog zone. The networks of a list are in the mono face.
export function QueryFromLine({ zone }: { zone: Pick<ZoneRow, "query_from"> }) {
  const line = queryFromLine(zone)
  return (
    <p className={line.warn ? "text-ochre" : "text-muted-foreground"}>
      <Trans
        i18nKey={line.phrase.key}
        values={line.phrase.values}
        components={{ networks: <span className="font-mono break-all tabular-nums" /> }}
      />
    </p>
  )
}
