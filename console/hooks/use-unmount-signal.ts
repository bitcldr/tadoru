"use client"

import { useCallback, useEffect, useRef } from "react"

// A function that gives the signal of the life of a component. The signal
// stops when the component unmounts. A read that a click starts, outside a
// poll, takes it, so its answer never fills a page that has closed.
export function useUnmountSignal(): () => AbortSignal {
  const life = useRef<AbortController | null>(null)
  useEffect(() => {
    const controller = new AbortController()
    life.current = controller
    return () => controller.abort()
  }, [])
  return useCallback(() => {
    life.current ??= new AbortController()
    return life.current.signal
  }, [])
}
