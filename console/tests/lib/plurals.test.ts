// A text with a count has a form for one, such as "1 name", in the key that
// ends in "_one". Without it, the screen says "1 days" or "1 queries".
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import i18next from "i18next"

import type { SourceReport } from "../../lib/api/blocklists.ts"
import { refreshAllSummary, type RunOutcome } from "../../features/blocklists/refresh-run.ts"
import { passPhrase } from "../../features/blocklists/view.ts"
import { pickFirstPhrase } from "../../lib/drafts/conflicts.ts"
import { restartPhrase } from "../../lib/drafts/draft.ts"
import { savedPhrase, stillStoredPhrase } from "../../lib/drafts/form.ts"

type Messages = { [key: string]: string | Messages }

function texts(node: Messages, prefix = ""): [string, string][] {
  return Object.entries(node).flatMap(([key, value]) =>
    typeof value === "string" ? [[`${prefix}${key}`, value] as [string, string]] : texts(value, `${prefix}${key}.`),
  )
}

test("each text with a count in common.json has a form for one", () => {
  const messages = JSON.parse(
    readFileSync(new URL("../../i18n/locales/en/common.json", import.meta.url), "utf8"),
  ) as Messages
  const all = new Map(texts(messages))
  const counted = [...all].filter(([key, text]) => text.includes("{{count") && !key.endsWith("_one"))
  assert.ok(counted.length > 10, `only ${counted.length} texts with a count`)
  for (const [key, text] of counted) {
    // The form for more is the key with no ending, such as
    // unsaved.description, next to unsaved.description_one.
    assert.ok(!key.endsWith("_other"), `${key}: use the key with no ending, not _other`)
    const one = all.get(`${key}_one`)
    assert.equal(typeof one, "string", `${key}_one`)
    assert.notEqual(one, text, `${key}_one`)
  }
})

// The texts of the three actions of the blocklists page, each with a count
// of one and of more, as i18next gives them on the screen.
test("the actions of the blocklists page use the form for one with a count of one", async () => {
  const messages = JSON.parse(readFileSync(new URL("../../i18n/locales/en/common.json", import.meta.url), "utf8"))
  const i18n = i18next.createInstance()
  await i18n.init({
    lng: "en",
    resources: { en: { common: messages } },
    defaultNS: "common",
    interpolation: { escapeValue: false },
  })
  const say = ({ key, values }: { key: string; values: Record<string, unknown> }) => i18n.t(key, values)
  const report = (rules: number): SourceReport => ({
    id: "tiny",
    action: "block",
    uploaded: false,
    origin: "lists/tiny.txt",
    state: "ok",
    serving: {
      rules,
      bytes: 40,
      counts: {
        lines: 0,
        candidates: 0,
        duplicates: 0,
        ignored: 0,
        unsupported: 0,
        invalid: 0,
        cancelled: 0,
        cancels_unmatched: 0,
        unread: { modifier: 0, regex: 0, wildcard: 0, leading_dot: 0, cosmetic: 0, url: 0, other: 0 },
      },
    },
  })
  const fault = { type: "/problems/pass-failed", title: "x", status: 500 }
  const phrase = (outcome: RunOutcome) => {
    const summary = refreshAllSummary(outcome)
    return summary && "key" in summary ? summary : null
  }
  const cases: [{ key: string; values: Record<string, unknown> } | null, string][] = [
    [phrase({ kind: "ended", refreshed: 1 }), "1 list refreshed"],
    [phrase({ kind: "ended", refreshed: 3 }), "3 lists refreshed"],
    [phrase({ kind: "done", sources: [{ id: "a", outcome: "removed" }] }), "0 of 1 list refreshed"],
    [
      phrase({ kind: "failed", refreshed: 0, count: 3, problem: fault }),
      "0 of 3 lists refreshed. A fault ended the run. Read the log of the server.",
    ],
    [passPhrase("tiny", { kind: "done", source: report(1) }, "operator"), "tiny serves 1 rule"],
    [passPhrase("tiny", { kind: "done", source: report(1200) }, "operator"), "tiny serves 1,200 rules"],
    [{ key: "blocklists.refreshing", values: { current: 2, total: 3 } }, "Refreshing 2 of 3"],
  ]
  for (const [phrase, text] of cases) {
    assert.ok(phrase, text)
    assert.equal(say(phrase), text)
  }
})

// The texts of the review and the save of a settings form, each with a count
// of one and of more.
test("the review and the save of a settings form use the form for one with a count of one", async () => {
  const messages = JSON.parse(readFileSync(new URL("../../i18n/locales/en/common.json", import.meta.url), "utf8"))
  const i18n = i18next.createInstance()
  await i18n.init({
    lng: "en",
    resources: { en: { common: messages } },
    defaultNS: "common",
    interpolation: { escapeValue: false },
  })
  const say = ({ key, values }: { key: string; values: Record<string, unknown> }) => i18n.t(key, values)
  const change = (restart: boolean) => ({ key: "udp_workers", old: 2, new: 4, restart })
  const clear = "DELETE /api/querylog"
  const cases: [{ key: string; values: Record<string, unknown> } | null, string][] = [
    [{ key: "settings.changes", values: { count: 1 } }, "1 change"],
    [{ key: "settings.changes", values: { count: 2 } }, "2 changes"],
    [restartPhrase([change(true)]), "1 setting applies only after a restart of the server."],
    [restartPhrase([change(true), change(true)]), "2 settings apply only after a restart of the server."],
    [savedPhrase(42), "Changes saved as revision 42"],
    [
      { key: "settings.waitsRestart", values: { count: 1 } },
      "1 saved setting of This node waits for a restart of the server.",
    ],
    [
      { key: "settings.waitsRestart", values: { count: 2 } },
      "2 saved settings of This node wait for a restart of the server.",
    ],
    [pickFirstPhrase(1), "Pick a value for 1 setting first"],
    [pickFirstPhrase(3), "Pick a value for 3 settings first"],
    [stillStoredPhrase({ column: "name", rows: 1, clear_with: clear }), "The query log still holds the names of 1 row"],
    [
      stillStoredPhrase({ column: "name", rows: 4120, clear_with: clear }),
      "The query log still holds the names of 4,120 rows",
    ],
    [
      stillStoredPhrase({ column: "client", rows: 1, clear_with: clear }),
      "The query log still holds the addresses of 1 row",
    ],
    [
      stillStoredPhrase({ column: "client", rows: 3, clear_with: clear }),
      "The query log still holds the addresses of 3 rows",
    ],
    [stillStoredPhrase({ column: "name", clear_with: clear }), "The query log still holds the names of some rows"],
  ]
  for (const [phrase, text] of cases) {
    assert.ok(phrase, text)
    assert.equal(say(phrase), text)
  }
})
