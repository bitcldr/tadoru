// The rules of "Add a known list": the rows of the picker with their state,
// the search, the pick, the facts of a row, and the two views of the drawer.
// The design is in docs/07-parity/03-blocklists.md, under "Add a known list"
// (ADR-070). catalog-drawer.tsx draws the picker.

import type { KnownList } from "../../lib/api/blocklists.ts"
import { hasRoute } from "../../lib/api/capabilities.ts"
import type { OpenApiDocument } from "../../lib/api/openapi.ts"
import type { Translate } from "../../lib/feedback/problem-message.ts"
import type { ArmedWords } from "../../lib/form-close.ts"
import type { Entry } from "../../lib/drafts/list-changes.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { fold, wordsOf } from "../../lib/places/match.ts"

// "Add a known list" shows only where the server has the route. An operator
// and an admin see it, as "Add a list".
export function offersCatalog(spec: OpenApiDocument): boolean {
  return hasRoute(spec, "get", "/api/blocking/catalog")
}

// The topics of the schema CatalogTopic, in the order of the words table.
const TOPICS: ReadonlySet<string> = new Set(["ads", "privacy", "security", "adult", "gambling", "social", "fixes"])

// The word of a topic. A topic of a newer server shows as the server writes it.
export function topicWord(topic: string): Phrase {
  if (TOPICS.has(topic)) return { key: `blocklists.known.topicOf.${topic}`, values: {} }
  return { key: "blocklists.known.topicOf.other", values: { topic } }
}

// A row that a source of the running revision reads is "In use as", and a
// row whose address a source of the draft holds is "In your changes as".
// Neither can be picked. The running source wins.
export type RowState = { kind: "free" } | { kind: "inUse"; id: string } | { kind: "inDraft"; id: string }

export type CatalogRow = { list: KnownList; state: RowState }

// The rows that the search finds, in the order of the server. `draft` holds
// the entries of the draft of the sources. Each word of the search must be in
// the title, the publisher or the word of the topic, with no case and no
// accent (wordsOf), so "oisd ads" finds oisd by its title and its topic.
export function catalogRows(
  catalog: readonly KnownList[],
  draft: readonly Entry[],
  search: string,
  t: Translate,
): CatalogRow[] {
  const words = wordsOf(search)
  const matches = (list: KnownList) => {
    const topic = topicWord(list.topic)
    const texts = [list.title, list.publisher, t(topic.key, topic.values)].map(fold)
    return words.every((word) => texts.some((text) => text.includes(word)))
  }
  return catalog.filter(matches).map((list) => ({ list, state: stateOf(list, draft) }))
}

function stateOf(list: KnownList, draft: readonly Entry[]): RowState {
  if (list.source !== undefined) return { kind: "inUse", id: list.source }
  const url = addressKey(list.url)
  const held = draft.find((entry) => typeof entry.url === "string" && addressKey(entry.url) === url)
  return held === undefined ? { kind: "free" } : { kind: "inDraft", id: String(held.id ?? "") }
}

// An address as the server compares it for `source`: the scheme and the host,
// with its port, in lower case, and the rest byte for byte, after a trim of
// the spaces at its ends. A text that URL cannot read stays as it is.
export function addressKey(text: string): string {
  const trimmed = text.trim()
  try {
    if (new URL(trimmed).host === "") return trimmed
  } catch {
    return trimmed
  }
  const slashes = trimmed.indexOf("//")
  if (slashes === -1) return trimmed
  const start = slashes + 2
  const length = trimmed.slice(start).search(/[/?#]/)
  const end = length === -1 ? trimmed.length : start + length
  return trimmed.slice(0, end).toLowerCase() + trimmed.slice(end)
}

// The pick that the picker shows: the id of a row that the search shows and
// that can be picked, or null. A search that hides the pick clears it.
export function shownPick(rows: readonly CatalogRow[], picked: string | null): string | null {
  return rows.some((row) => row.list.id === picked && row.state.kind === "free") ? picked : null
}

// The two views of the drawer (ADR-070.3): the picker shows first, and the
// form of a new source second. "Use this list" shows the form, and "Done"
// and a back show the picker. A close of the form by the user is the step
// `back` of closeStep, and a close of the picker closes the drawer, so
// neither is an event here.
export type KnownView = "picker" | "form"
export type KnownEvent = "use" | "done" | "back"

export function knownView(event: KnownEvent): KnownView {
  return event === "use" ? "form" : "picker"
}

// The pick after an event: "Done" clears it, and a back keeps it.
export function keptPick(event: KnownEvent, picked: string | null): string | null {
  return event === "done" ? null : picked
}

// The words of the armed "Back" of the form, which goes back and does not
// close (ADR-070.3, ADR-054).
export const BACK_WORDS: ArmedWords = { word: "blocklists.known.backArmed", line: "blocklists.known.backAgain" }

// The entry that "Use this list" puts in the form of a new source.
export function knownEntry(list: KnownList): Entry {
  return { id: list.id, url: list.url, action: list.action, format: list.format, subtree: list.subtree }
}

// The facts of the picked row. An action of a newer server shows as the
// server writes it. The home page shows only where safeLink keeps it.
export type KnownFacts = { action: Phrase | string; size: Phrase; homepage: string | null }

export function knownFacts(list: KnownList): KnownFacts {
  const action: string = list.action
  return {
    action:
      action === "block" || action === "allow"
        ? { key: action === "block" ? "blocklists.known.blocks" : "blocklists.known.allows", values: {} }
        : action,
    size: { key: "blocklists.known.size", values: { count: list.names, date: list.as_of } },
    homepage: safeLink(list.homepage),
  }
}

// The address of a link, only where URL reads it with the protocol https:.
export function safeLink(text: string): string | null {
  try {
    const url = new URL(text)
    return url.protocol === "https:" ? url.href : null
  } catch {
    return null
  }
}
