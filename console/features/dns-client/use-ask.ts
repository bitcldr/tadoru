import { useMutation } from "@tanstack/react-query"
import { useEffect, useRef } from "react"

import { askDnsServer, type DnsClientQuery, type DnsClientReply } from "@/lib/api/dns-client"
import type { Problem } from "@/lib/api/problem"
import { askWithRetry } from "@/features/dns-client/asking"

// The ask of the DNS client, as a mutation of TanStack Query. A mutation has no key, so no part
// of the query goes into the cache of queries, and gcTime 0 drops the mutation as soon as the
// page goes (docs/07-parity/04-tools.md, "What the page never keeps"). The ask writes nothing,
// so it marks nothing stale. A move away from the page aborts the request in flight. The server
// still runs the query to its end.
export function useAsk() {
  const controller = useRef<AbortController | null>(null)
  useEffect(
    () => () => {
      controller.current?.abort()
    },
    [],
  )
  return useMutation<DnsClientReply, Problem, DnsClientQuery>({
    gcTime: 0,
    mutationFn: async (query) => {
      controller.current?.abort()
      const own = new AbortController()
      controller.current = own
      const result = await askWithRetry(query, { ask: askDnsServer, signal: own.signal })
      if (!result.ok) throw result.problem
      return result.data
    },
  })
}
