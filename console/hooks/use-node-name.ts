import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useEffect, useRef, useState } from "react"

import { infoQuery } from "@/lib/api/info"
import { keys } from "@/lib/api/keys"

// The event that a save of node.toml sends, so the top bar reads the name
// again at once.
const NODE_SAVED = "tadoru:node-saved"

// Tells the top bar that node.toml changed. The settings form calls it after
// a save of node.toml.
export function nodeSaved(): void {
  window.dispatchEvent(new Event(NODE_SAVED))
}

// The name of the node from GET /api/info, or null before the answer and
// when the server gives none. The info query reads again at each move to
// another page, and after each save of node.toml, so a new name from the This
// node page shows at once. The version under "Help" reads the same query, so
// it is never older than the last move. A failed read keeps the last answer.
export function useNodeName(pathname: string): string | null {
  const client = useQueryClient()
  const info = useQuery(infoQuery())
  const [saves, setSaves] = useState(0)
  useEffect(() => {
    const count = () => setSaves((n) => n + 1)
    window.addEventListener(NODE_SAVED, count)
    return () => window.removeEventListener(NODE_SAVED, count)
  }, [])
  // The first render reads already, so only a later move or save reads again.
  const first = useRef(true)
  useEffect(() => {
    if (first.current) {
      first.current = false
      return
    }
    void client.invalidateQueries({ queryKey: keys.info, exact: true })
  }, [client, pathname, saves])
  return info.data?.node ?? null
}
