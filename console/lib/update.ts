// What the update check of the server found, from the field update of GET /api/info, as keys of
// common.json and their values. The popup of the status icon shows it. The server checks about
// once a day and never downloads or installs a release. This file gives no words.

import type { Info, Update, UpdateReason } from "./api/info.ts"
import { formatHourOfDate } from "./format.ts"
import type { Phrase } from "./phrase.ts"

// The part of the popup about releases: one main line, the link to the release notes where a
// newer release is known, and the notes in the muted color under them.
export type UpdateView = {
  main: Phrase
  link: { href: string; phrase: Phrase } | null
  notes: Phrase[]
}

// The line of each reason of a failed check. Each reason of the server has an entry, so a new
// reason fails the type check until it has its words. A reason of a newer server gets `other`.
const REASONS = {
  connect: "connect",
  proxy: "proxy",
  tls: "tls",
  timeout: "timeout",
  unavailable: "unavailable",
  limit: "limit",
  status: "status",
  body: "body",
  version: "version",
} satisfies Record<UpdateReason, string>

// Whether the release that the check names is a pre-release. The server decides: `update.prerelease`
// is true by the tag or by the pre-release flag of GitHub, and the console takes it where it is
// present. An older server leaves the field out, and then the console falls back to the rule of
// the version. The fallback is for a server of an older build.
export function isPrereleaseOf(update: Update, latest: string): boolean {
  return typeof update.prerelease === "boolean" ? update.prerelease : isPrerelease(latest)
}

// The fallback rule: a pre-release has a "-" after the core of its version, as item 9 of Semantic
// Versioning 2.0.0 says, such as 1.3.0-rc.1. It misses a release with a plain tag that GitHub flags
// as a pre-release, which only the field of the server knows.
export function isPrerelease(version: string): boolean {
  return version.includes("-")
}

// The page of the release where it reads as a URL with the scheme https:, and null otherwise.
// The server builds it from a tag on GitHub, so this only stops a value that no server sends
// from becoming the target of a link.
export function releaseUrl(update: Update): string | null {
  if (!update.url) return null
  try {
    return new URL(update.url).protocol === "https:" ? update.url : null
  } catch {
    return null
  }
}

// The newer release that the check names, with its link, also one that a failed check keeps.
// Null where no newer release is known, where the answer does not name it, or where its link does
// not pass releaseUrl.
export function newerRelease(info: Info): { latest: string; url: string; prerelease: boolean } | null {
  const update = info.update
  if (!update || update.newer !== true || !update.latest) return null
  const url = releaseUrl(update)
  return url ? { latest: update.latest, url, prerelease: isPrereleaseOf(update, update.latest) } : null
}

// The part of the popup for each state of the check, or null while the check is off. A time that
// the answer does not give drops its note, and the console guesses none.
export function updatePart(info: Info): UpdateView | null {
  const update = info.update
  if (!update) return null
  const checked = timeOf(update.checked_at)
  switch (update.state) {
    case "waiting":
      return { main: phrase("update.waiting"), link: null, notes: [phrase("update.waitingNote")] }
    case "ok": {
      if (update.newer === true) {
        return newerPart(info, update, checked ? [phrase("update.checked", { time: checked })] : [])
      }
      return {
        main: phrase("update.none", { version: info.version }),
        link: null,
        notes: checked ? [phrase("update.checked", { time: checked })] : [],
      }
    }
    case "failed": {
      const reason = reasonPhrase(update.reason)
      const good = timeOf(update.good_at)
      const failedLast = checked ? [phrase("update.failedLast", { time: checked })] : []
      if (update.newer === true) {
        const found = good && checked ? [phrase("update.foundThen", { good, time: checked })] : failedLast
        return newerPart(info, update, [...found, ...reason])
      }
      if (update.newer === false) {
        const main = good
          ? phrase("update.noneThen", { version: info.version, time: good })
          : phrase("update.none", { version: info.version })
        return { main, link: null, notes: [...failedLast, ...reason] }
      }
      const main = checked ? phrase("update.failed", { time: checked }) : phrase("update.failedPlain")
      return { main, link: null, notes: reason }
    }
    default:
      return null
  }
}

// The part of a newer release: the version that runs comes from the same answer, so the two
// numbers never come from two reads. Without latest, the part cannot name the release.
function newerPart(info: Info, update: Update, notes: Phrase[]): UpdateView | null {
  const latest = update.latest
  if (!latest) return null
  const pre = isPrereleaseOf(update, latest)
  const url = releaseUrl(update)
  return {
    main: phrase(pre ? "update.newerPre" : "update.newer", { latest, version: info.version }),
    link: url ? { href: url, phrase: phrase("update.notes", { latest }) } : null,
    notes: pre ? [phrase("update.preNote"), ...notes] : notes,
  }
}

function reasonPhrase(reason: Update["reason"]): Phrase[] {
  if (!reason) return []
  return Object.hasOwn(REASONS, reason)
    ? [phrase(`update.reason.${REASONS[reason]}`)]
    : [phrase("update.reason.other", { reason })]
}

// Seconds since 1970 as "2026-11-25 10:14" in the time zone of the browser, or null.
function timeOf(seconds: number | null | undefined): string | null {
  return typeof seconds === "number" ? formatHourOfDate(seconds * 1000) : null
}

function phrase(key: string, values: Phrase["values"] = {}): Phrase {
  return { key, values }
}
