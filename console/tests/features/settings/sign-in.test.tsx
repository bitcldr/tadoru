// The page Sign-in, rendered at its route: the settings, the callback address, the client secret and the states
// of the read. Who can open it has its tests in tests/app/. Each assert compares a text, a number or a boolean.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { SignInPage } from "@/features/settings/sign-in"
import type { SignInSettings } from "@/lib/api/sign-in-settings"
import { fieldsOf } from "@/lib/drafts/fields"

import { NO_PROVIDER, SIGN_IN } from "../../fixtures/sign-in.ts"
import { english, json, problem } from "../../helpers.ts"
import { callsTo, DOCUMENT_READS, DOCUMENT_WORDS, documentAnswer, renderPage, serve } from "../../render-page.tsx"

const words = (key: string) => String(english(key))
const label = (key: string) => words(`settingsFields.signIn.${key}.label`)
const PATH = "/api/sign-in-settings"

function play(read: "loaded" | "loading" | "failed", ...answers: (() => Response | Promise<Response>)[]) {
  let reads = 0
  return serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer(read)
    if (path !== PATH || request.method !== "GET") return undefined
    const answer = answers[Math.min(reads, answers.length - 1)]
    reads += 1
    return answer?.()
  })
}

const open = (search = "") => renderPage(SignInPage, { route: "settings/sign-in", at: `/settings/sign-in/${search}` })
const row = (name: string) => screen.findByRole("group", { name })
const says = async (name: string, text: string) =>
  waitFor(async () => assert.equal((await row(name)).textContent?.includes(text), true, `${name}: ${text}`))
const gives = (settings: SignInSettings) => () => json(settings)

for (const read of DOCUMENT_READS) {
  test(`each setting shows as text, with no input and no button that saves, ${DOCUMENT_WORDS[read]}`, async () => {
    const { calls } = play(read, gives(SIGN_IN))
    open()
    await says(label("oidc.enabled"), words("settings.on"))
    await says(label("oidc.name"), "Company login")
    await says(label("oidc.issuer"), "https://id.example.net/")
    await says(label("oidc.metadata_url"), words("settings.notSet"))
    await says(label("oidc.client_id"), "tadoru")
    await says(label("oidc.client_auth"), "In the body of the request")
    await says(label("oidc.scopes"), "groups")
    await says(label("oidc.groups_claim"), "roles")
    await says(label("oidc.sign_up"), "Nobody")
    await says(label("outside_login_days"), "14")
    await says(words("signIn.secret.label"), "Set")
    assert.equal(screen.getAllByRole("group").length, fieldsOf("signIn").length + 2, "a row for each, and the callback")
    // The one text box is the callback address, which nobody can change.
    const boxes = screen.getAllByRole<HTMLTextAreaElement>("textbox")
    assert.deepEqual(
      boxes.map((box) => [box.value, box.readOnly]),
      [[SIGN_IN.callback, true]],
    )
    assert.equal(screen.queryAllByRole("switch").length, 0)
    assert.equal(screen.queryAllByRole("tab").length, 0)
    assert.equal(callsTo(calls, "GET", PATH).length, 1)
    assert.equal(calls.filter((call) => call.init.method !== "GET").length, 0)
  })
}

test("with no address of the console, the page gives no callback address and links to the setting", async () => {
  play("loaded", gives({ ...SIGN_IN, callback: null }))
  open()
  const link = await screen.findByRole("link", { name: words("settingsFields.node.console_url.label") })
  assert.equal(link.getAttribute("href"), "/settings/node/?tab=diskAndApi&setting=console_url")
  assert.equal(screen.queryAllByRole("textbox").length, 0)
  assert.equal(screen.queryAllByText(words("signIn.callback.help")).length, 0)
})

test("the default of a closed word reads as its value does, and another default as it is", async () => {
  play("loaded", gives(SIGN_IN))
  open()
  await says(label("oidc.sign_up"), "Default: People of a mapped group.")
  await says(label("oidc.client_auth"), "Default: In the header of the request.")
  await says(label("oidc.groups_claim"), "Default: groups.")
})

test("with no provider, the page says what a provider is and still gives the callback address", async () => {
  play("loaded", gives({ ...NO_PROVIDER, callback: SIGN_IN.callback }))
  open()
  await screen.findByText(words("signIn.none"))
  assert.equal(screen.getByRole<HTMLTextAreaElement>("textbox").value, SIGN_IN.callback)
  assert.equal(screen.queryAllByText(label("oidc.issuer")).length, 0)
  assert.equal(screen.queryAllByText(words("signIn.secret.label")).length, 0)
})

test("with no provider, a setting of the address shows its row under the empty block, and keeps it", async () => {
  play("loaded", gives(NO_PROVIDER))
  open("?setting=oidc.scopes")
  await waitFor(() => assert.equal(document.activeElement?.id, "setting-signIn-oidc-scopes-row"))
  await screen.findByText(words("signIn.none"))
  await says(label("oidc.scopes"), "openid")
})

test("with no provider, an unknown setting of the address shows no row", async () => {
  play("loaded", gives(NO_PROVIDER))
  open("?setting=oidc.later")
  await screen.findByText(words("signIn.none"))
  assert.equal(screen.queryAllByText(label("oidc.scopes")).length, 0)
})

const { settings: DEFAULTS } = NO_PROVIDER
for (const [what, answer] of [
  ["other scopes", { ...NO_PROVIDER, settings: { ...DEFAULTS, oidc: { ...DEFAULTS.oidc, scopes: ["openid"] } } }],
  ["another number of days", { ...NO_PROVIDER, settings: { ...DEFAULTS, outside_login_days: 7 } }],
  ["a client secret", { ...NO_PROVIDER, client_secret: "other_provider" }],
] as const satisfies [string, SignInSettings][]) {
  test(`with no provider and ${what}, the rows show under the empty block`, async () => {
    play("loaded", gives(answer))
    open()
    await says(label("oidc.scopes"), "openid")
    assert.equal(screen.queryAllByText(words("signIn.none")).length, 1)
  })
}

test("each setting shows its name in the file, and a closed word the word of the file", async () => {
  play("loaded", gives(SIGN_IN))
  open()
  for (const { key } of fieldsOf("signIn")) await says(label(key), key)
  await says(label("oidc.sign_up"), "Nobody off")
  await says(label("oidc.client_auth"), " post")
})

for (const [state, key] of [
  ["absent", "signIn.secret.absent"],
  ["ready", "signIn.secret.ready"],
  ["other_provider", "signIn.secret.otherProvider"],
  ["unreadable", "signIn.secret.unreadable"],
] as const) {
  test(`the client secret in the state ${state} says so`, async () => {
    play("loaded", gives({ ...SIGN_IN, client_secret: state }))
    open()
    const secret = await row(words("signIn.secret.label"))
    assert.equal(within(secret).queryAllByText(words(key)).length, 1)
  })
}

test("a state of the client secret that the console does not know shows as it came", async () => {
  play("loaded", () => json({ ...SIGN_IN, client_secret: "expired" }))
  open()
  await says(words("signIn.secret.label"), "expired")
})

test("a setting of the address takes the focus, as the search box opens it", async () => {
  play("loaded", gives(SIGN_IN))
  open("?setting=oidc.client_id")
  await waitFor(() => assert.equal(document.activeElement?.id, "setting-signIn-oidc-client_id-row"))
})

test("a failed read gives its problem and Try again, which reads once more", async () => {
  const user = userEvent.setup()
  play("loaded", () => problem(503, { type: "/problems/unavailable", title: "Nothing answers" }), gives(SIGN_IN))
  open()
  await screen.findByText("Nothing answers")
  await user.click(screen.getByRole("button", { name: words("feedback.tryAgain") }))
  await says(label("oidc.client_id"), "tadoru")
})

test("a later read that fails keeps the settings, and one that is refused with 403 takes them away", async () => {
  const user = userEvent.setup()
  play(
    "loaded",
    gives(SIGN_IN),
    () => problem(503, { type: "/problems/unavailable", title: "Nothing answers" }),
    () => problem(403, { type: "/problems/forbidden", title: "Not for you" }),
  )
  open()
  await says(label("oidc.client_id"), "tadoru")
  const again = () => user.click(screen.getByRole("button", { name: words("settings.readAgain") }))
  await again()
  await waitFor(() => assert.equal(document.body.textContent?.includes("Nothing answers"), true))
  assert.equal(screen.queryAllByText("tadoru").length, 1)
  await again()
  await screen.findByText(words("accounts.adminOnly"))
  assert.equal(screen.queryAllByText("tadoru").length, 0)
  assert.equal(document.body.innerHTML.includes("id.example.net"), false)
})
