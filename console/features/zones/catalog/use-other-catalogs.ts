import { useQueries, useQuery } from "@tanstack/react-query"

import type { Problem } from "@/lib/api/problem"
import { type ZoneRow, zonesQuery } from "@/lib/api/zones"
import { otherCatalogIds, otherCatalogs, type OtherCatalogs } from "@/features/zones/catalog/catalog"
import { zoneQuery } from "@/features/zones/reads"

export type OtherCatalogReads = {
  state: OtherCatalogs
  // The rows of the list, for "Add member", once the list is in.
  list: readonly ZoneRow[] | undefined
  // "Try again": each read that failed reads again.
  retry: () => void
  retrying: boolean
}

// The reads of the other catalog zones, for an account that can change the settings on the page of a
// catalog zone: the list of the zones, then each other zone of kind
// `catalog`. The read of a primary does not name its catalog zone, so this
// is how the page knows which zones another catalog zone lists. A viewer
// makes no read (`enabled` false), and the state stays "loading", so no row
// gets a menu. The reads share the cache of the list and of each zone.
export function useOtherCatalogs(catalog: ZoneRow, enabled: boolean): OtherCatalogReads {
  const list = useQuery({ ...zonesQuery(), enabled })
  const ids = list.data === undefined ? [] : otherCatalogIds(list.data.data, catalog.id)
  const reads = useQueries({ queries: ids.map((id) => ({ ...zoneQuery(id), enabled })) })
  const state = enabled
    ? otherCatalogs(
        { data: list.data?.data, error: list.error as Problem | null },
        reads.map((read) => ({ data: read.data?.data, error: read.error as Problem | null })),
      )
    : ({ kind: "loading" } as const)
  const failed = reads.filter((read) => read.error !== null)
  return {
    state,
    list: list.data?.data,
    // The list reads again too, so a catalog zone that went drops out of it.
    retry: () => {
      void list.refetch()
      for (const read of failed) void read.refetch()
    },
    retrying: list.isFetching || failed.some((read) => read.isFetching),
  }
}
