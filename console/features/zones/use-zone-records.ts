"use client"

import { useCallback, useEffect, useRef, useState } from "react"

import type { Problem } from "@/lib/api/problem"
import { type RecordLine, type RecordsCursor, readRecords } from "@/lib/api/zones"
import type { Phrase } from "@/lib/phrase"
import { afterPage, firstPage } from "@/features/zones/paging"

export type ZoneRecords = {
  records: readonly RecordLine[]
  // The size of the page that came last, for "Load the next 1000 records".
  pageSize: number
  next: RecordsCursor | null
  // The ETag of the first page: the version of the records, which a change
  // of the records sends in If-Match. Every page of one read has the same
  // version. Undefined until the first page comes.
  etag: string | undefined
  problem: Problem | null
  notice: Phrase | null
  loading: boolean
  loadNext: () => void
  restart: () => void
}

// The records of one zone, page by page. It reads the first page on open and
// when `restart` runs. `loadNext` adds the next page. A failed page keeps the
// lines that are loaded. A 409 starts again from the first page.
export function useZoneRecords(id: string): ZoneRecords {
  const [records, setRecords] = useState<readonly RecordLine[]>([])
  const [pageSize, setPageSize] = useState(0)
  const [next, setNext] = useState<RecordsCursor | null>(null)
  const [etag, setEtag] = useState<string | undefined>(undefined)
  const [problem, setProblem] = useState<Problem | null>(null)
  const [notice, setNotice] = useState<Phrase | null>(null)
  const [loading, setLoading] = useState(true)
  const loaded = useRef<readonly RecordLine[]>([])
  const control = useRef<AbortController | null>(null)

  // Reads from `cursor` and sets the state when the answer comes. It sets
  // none before, so an effect may call it.
  const run = useCallback(
    async (cursor: RecordsCursor) => {
      control.current?.abort()
      const controller = new AbortController()
      control.current = controller
      let from = cursor
      for (;;) {
        const before = loaded.current
        const result = await readRecords(id, from, controller.signal)
        const step = afterPage(before, result)
        if (controller.signal.aborted) return
        if (step.kind === "restart") {
          loaded.current = []
          setRecords([])
          setNotice(step.notice)
          from = step.next
          continue
        }
        loaded.current = step.records
        setRecords(step.records)
        if (step.kind === "loaded") {
          if (from.version === undefined && result.ok) setEtag(result.etag)
          setPageSize(step.records.length - before.length)
          setNext(step.next)
          setProblem(null)
        } else {
          // A failed page keeps the lines and offers the same page again.
          setNext(from)
          setProblem(step.problem)
        }
        setLoading(false)
        return
      }
    },
    [id],
  )

  // The page that holds this hook gives it a new key for a new id, so the
  // state starts empty and loading.
  useEffect(() => {
    void run(firstPage())
    return () => control.current?.abort()
  }, [run])

  const restart = useCallback(() => {
    loaded.current = []
    setRecords([])
    setNext(null)
    setEtag(undefined)
    setProblem(null)
    setNotice(null)
    setLoading(true)
    void run(firstPage())
  }, [run])

  const loadNext = useCallback(() => {
    if (next === null) return
    setNotice(null)
    setLoading(true)
    void run(next)
  }, [run, next])

  return { records, pageSize, next, etag, problem, notice, loading, loadNext, restart }
}
