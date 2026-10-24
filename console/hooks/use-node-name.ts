"use client"

import { useEffect, useState } from "react"

import { readInfo } from "@/lib/api/info"

// The event that a save of node.toml sends, so the sidebar reads the name
// again at once.
const NODE_SAVED = "tadoru:node-saved"

// Tells the sidebar that node.toml changed. The settings form calls it after
// a save of node.toml.
export function nodeSaved(): void {
  window.dispatchEvent(new Event(NODE_SAVED))
}

// The name of the node from GET /api/info, or null before the answer and
// when the server gives none. The read runs again at each move to another
// page, and after each save of node.toml, so a new name from the This node
// page shows at once. A failed read keeps the last name.
export function useNodeName(pathname: string): string | null {
  const [name, setName] = useState<string | null>(null)
  const [saves, setSaves] = useState(0)
  useEffect(() => {
    const count = () => setSaves((n) => n + 1)
    window.addEventListener(NODE_SAVED, count)
    return () => window.removeEventListener(NODE_SAVED, count)
  }, [])
  useEffect(() => {
    const controller = new AbortController()
    void readInfo(controller.signal).then((result) => {
      if (result.ok) setName(result.data.node ?? null)
    })
    return () => controller.abort()
  }, [pathname, saves])
  return name
}
