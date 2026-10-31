"use client"

import { useEffect, useState } from "react"

import type { Result } from "@/lib/api/client"
import { readSetup, type SetupState } from "@/lib/api/setup"
import { type SetupView, setupView } from "@/features/session/setup-view"

// Reads GET /api/setup once when the page opens. An unmount stops the read.
export function useSetupView(): SetupView {
  const [answer, setAnswer] = useState<Result<SetupState>>()
  useEffect(() => {
    const controller = new AbortController()
    void readSetup(controller.signal).then((result) => {
      if (!controller.signal.aborted) setAnswer(result)
    })
    return () => controller.abort()
  }, [])
  return setupView(answer)
}
