"use client"

import { useEffect, useState } from "react"

import { readInfo } from "@/lib/api/info"

// The name of the node from GET /api/info, or null before the answer and
// when the server gives none. The read runs again at each move to another
// page, so a new name from the This node page shows after the next move. A
// failed read keeps the last name.
export function useNodeName(pathname: string): string | null {
  const [name, setName] = useState<string | null>(null)
  useEffect(() => {
    const controller = new AbortController()
    void readInfo(controller.signal).then((result) => {
      if (result.ok) setName(result.data.node ?? null)
    })
    return () => controller.abort()
  }, [pathname])
  return name
}
