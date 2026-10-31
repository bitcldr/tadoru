import { QueryClientProvider } from "@tanstack/react-query"
import { RouterProvider } from "@tanstack/react-router"
import { StrictMode } from "react"
import { createRoot } from "react-dom/client"

import en from "@/i18n/locales/en/common.json"
import { makeQueryClient } from "@/lib/api/query-client"
import { withLastSlash } from "@/lib/nav-target"

import "@/i18n"
import "./fonts.css"
import "./globals.css"

import { makeRouter } from "./router"

const root = document.getElementById("root")

// A failure before the router draws, such as a failed start of the router. The pages of the
// console cannot draw then, so one line of fixed text says so, with no style attribute.
function fail() {
  const line = document.createElement("p")
  line.textContent = `${en.crash.title} ${en.crash.description}`
  root?.replaceChildren(line)
}

try {
  if (!root) throw new Error("index.html has no #root")
  // A path without its last "/", such as /settings/dns typed by hand, opens the same page, and the
  // address takes the "/" before the router starts, so a bookmark keeps one form. The router takes
  // both forms for one address, so a redirect of the router would not change the address.
  const { pathname, search, hash } = window.location
  const slashed = withLastSlash(pathname)
  if (slashed !== null) window.history.replaceState(window.history.state, "", `${slashed}${search}${hash}`)
  // The one cache of the answers of the server. The pages reach it through the provider, and the
  // routes through the context of the router.
  const queryClient = makeQueryClient()
  createRoot(root, { onUncaughtError: fail }).render(
    <StrictMode>
      <QueryClientProvider client={queryClient}>
        <RouterProvider router={makeRouter(queryClient)} />
      </QueryClientProvider>
    </StrictMode>,
  )
} catch {
  fail()
}
