// The header of a settings form, rendered (ADR-088): the title of the page, and the label "File"
// before the name of its file (the design page "The Shell", the labels of the values). Each assert
// compares a text, never an element (06-typescript-style.md, "Tests").
import assert from "node:assert/strict"

import { screen } from "@testing-library/react"
import { test } from "vitest"

import { SettingsForm } from "@/features/settings/form"

import { english, json, serverTag } from "../../helpers.ts"
import { documentAnswer, documentSettled, renderPage, serve } from "../../render-page.tsx"

const words = (key: string) => String(english(key))

test("the header names the page, then the label File and the name of its file", async () => {
  serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/server" && request.method === "GET")
      return json({ max_retries: 2 }, 200, { etag: serverTag(41) })
    return undefined
  })
  const { queryClient } = renderPage(() => <SettingsForm file="server" />, {
    route: "settings/dns",
    at: "/settings/dns/",
  })
  await documentSettled(queryClient, "loaded")
  const title = await screen.findByRole("heading", { level: 1 })
  assert.equal(title.textContent, words("settings.dns.title"))
  const file = screen.getByText(words("settings.dns.file"))
  assert.equal(file.parentElement?.textContent, `${words("settings.fileLabel")} ${words("settings.dns.file")}`)
})
