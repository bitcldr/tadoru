// The devices page of features/devices/page.tsx, rendered: the words of its screen, the forms of a
// device and of a group, the link of an address to its queries, and the edits that go to the server
// as one PATCH of clients.toml. The words of each key are in common.json, which words.test.ts holds
// to WORDS, the table of the words of the page. The server is a stub of fetch.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test, vi } from "vitest"

import { Devices } from "@/features/devices/page"
import { makeQueryClient } from "@/lib/api/query-client"

import { english, json, problem, serverTag } from "../../helpers.ts"
import { address, serve, session } from "../../page-mocks.tsx"

vi.mock("@tanstack/react-router", async (original) => (await import("../../page-mocks.tsx")).router(await original()))
vi.mock("@/components/nav/link", () => import("../../page-mocks.tsx"))
vi.mock("@/contexts/session", () => import("../../page-mocks.tsx"))
vi.mock("@/contexts/unsaved", () => import("../../page-mocks.tsx"))

const DEFAULT = { name: "default", sources: "all", resolved_sources: [], blocking: true, blocks: 0, allows: 0 }
const KIDS = { ...DEFAULT, name: "kids" }

// clients.toml with the devices of `client`, and the group kids. PATCH /api/clients saves its
// body as the server does, in a new revision.
function mount(client: Record<string, unknown>[], lists: string[] = []) {
  address.reset()
  const server = { file: { client, group: [{ name: "kids" }] } as Record<string, unknown>, revision: 3 }
  const calls = serve(({ method, url, body }) => {
    if (method === "GET" && url === "/api/clients") {
      // The server names laptop by its address, so the address links to its queries.
      const clients = [{ name: "laptop", group: "kids", addresses: ["192.0.2.10"], subnets: [], arrived_on: [] }]
      const groups = [{ ...DEFAULT, resolved_sources: lists }, KIDS]
      return json({ clients, file: server.file, groups }, 200, { etag: serverTag(server.revision) })
    }
    if (method === "PATCH" && url === "/api/clients") {
      server.file = { ...server.file, ...(JSON.parse(body) as Record<string, unknown>) }
      server.revision += 1
      return json({ revision: server.revision })
    }
    return problem(404, { type: "about:blank", title: "Not Found" })
  })
  render(
    <QueryClientProvider client={makeQueryClient()}>
      <Devices />
    </QueryClientProvider>,
  )
  return calls
}

const word = (key: string) => String(english(key))

// The text of the screen with the names of its controls, as a user and a screen reader get them.
function shown(): string {
  const names = [...document.querySelectorAll("[aria-label], [placeholder]")].map(
    (element) => `${element.getAttribute("aria-label") ?? ""} ${element.getAttribute("placeholder") ?? ""}`,
  )
  return `${document.body.textContent ?? ""} ${names.join(" ")}`
}

function shows(keys: readonly string[]) {
  const text = shown()
  for (const key of keys) assert.equal(text.includes(word(key)), true, `the screen shows no ${key}`)
}

// The options of a choice box of a form, by the label of its button.
async function options(user: ReturnType<typeof userEvent.setup>, form: HTMLElement, label: string) {
  await user.click(within(form).getByRole("combobox", { name: label }))
  const list = await screen.findAllByRole("option")
  const texts = list.map((option) => option.textContent ?? "")
  await user.keyboard("{Escape}")
  return texts
}

const LAPTOP = { name: "laptop", addresses: ["192.0.2.10"], group: "kids" }
const MANY = Array.from({ length: 60 }, (_, index) => ({
  name: `device-${index + 1}`,
  addresses: [`192.0.2.${index + 1}`],
}))
const PHONE = { name: "phone", addresses: ["192.0.2.20"] }

test("the table shows the devices, the row of every other device and the words of the screen", async () => {
  mount([LAPTOP, PHONE])
  await screen.findByRole("button", { name: "Actions of laptop" })
  assert.equal(screen.getByRole("heading", { level: 1 }).textContent, "Devices")
  // The last row of the table is every other device, by its words.
  const rows = within(screen.getByRole("table", { name: "Devices" })).getAllByRole("row")
  assert.equal(rows.at(-1)?.querySelector("td")?.textContent, "Every other device")
  shows([
    "devices.intro",
    "devices.readAgain",
    "devices.tabs",
    "devices.device",
    "devices.group",
    "devices.pickedBy",
    "devices.find",
    "devices.findHint",
    "devices.addDevice",
  ])
})

test("an address links to its queries of the last hour", async () => {
  mount([LAPTOP, PHONE])
  // The row can draw an address more than once, and each copy links to the same place.
  const links = await screen.findAllByRole("link", { name: "Show the queries of 192.0.2.10" })
  assert.deepEqual(
    [...new Set(links.map((link) => `${link.getAttribute("href")} ${link.textContent}`))],
    ["/queries/?device=192.0.2.10 192.0.2.10"],
  )
  // phone is not in the read of the server yet, so its address links nowhere.
  assert.equal(screen.queryAllByRole("link", { name: "Show the queries of 192.0.2.20" }).length, 0)
})

test("the form of a device has its name, its group, its addresses and its subnets", async () => {
  const user = userEvent.setup()
  mount([LAPTOP])
  await user.click(await screen.findByRole("button", { name: "Add a device" }))
  const form = await screen.findByRole("dialog")
  for (const label of ["Name", "Addresses", "Subnets"]) {
    assert.equal(within(form).getByRole("textbox", { name: label }) !== null, true, label)
  }
  shows(["devices.form.nameHelp", "devices.form.addressesHelp", "devices.form.subnetsHelp", "devices.form.arrivedOn"])
  assert.deepEqual(await options(user, form, "Group"), ["default", "kids"])
})

test("the form of a group offers each answer and each choice of the answer", async () => {
  const user = userEvent.setup()
  mount([LAPTOP])
  await user.click(await screen.findByRole("tab", { name: /^Groups/ }))
  await user.click(await screen.findByRole("button", { name: "Add a group" }))
  const form = await screen.findByRole("dialog")
  shows([
    "devices.form.blocking",
    "devices.form.lists",
    "devices.form.allLists",
    "devices.form.namedLists",
    "devices.form.blocked",
    "devices.form.allowed",
    "devices.form.more",
  ])
  assert.deepEqual(await options(user, form, "Answer to a blocked name"), [
    "The answer of blocking.toml",
    "Zero address, the address 0.0.0.0 or ::",
    "No data, the name has no address of that type",
    "NXDOMAIN, the name does not exist",
    "Address, the addresses below",
  ])
  // The answer "Address" asks for the two addresses.
  await user.click(within(form).getByRole("combobox", { name: "Answer to a blocked name" }))
  await user.click(await screen.findByRole("option", { name: "Address, the addresses below" }))
  for (const label of ["IPv4 address", "IPv6 address"]) {
    assert.equal(within(form).queryByRole("textbox", { name: label }) !== null, true, label)
  }
  await user.click(within(form).getByText("More of the answer"))
  const yesNo = ["As blocking.toml says", "Yes", "No"]
  assert.deepEqual(await options(user, form, "Test the names inside an answer"), yesNo)
  assert.deepEqual(await options(user, form, "Tell Firefox that this network filters DNS"), yesNo)
  assert.deepEqual(await options(user, form, "Private Relay of Apple"), ["As blocking.toml says", "Block", "Allow"])
})

test("an add, an edit and a removal go to the server as one PATCH of the list of devices", async () => {
  const user = userEvent.setup()
  const calls = mount([LAPTOP, PHONE])
  // Add tv.
  await user.click(await screen.findByRole("button", { name: "Add a device" }))
  let form = await screen.findByRole("dialog")
  await user.type(within(form).getByRole("textbox", { name: "Name" }), "tv")
  await user.type(within(form).getByRole("textbox", { name: "Addresses" }), "192.0.2.30")
  await user.click(within(form).getByRole("button", { name: "Done" }))
  await screen.findByRole("button", { name: "Actions of tv" })
  // Move laptop to another address.
  await user.click(screen.getByRole("button", { name: "Actions of laptop" }))
  await user.click(await screen.findByRole("menuitem", { name: "Edit" }))
  form = await screen.findByRole("dialog", { name: "Edit laptop" })
  const addresses = within(form).getByRole("textbox", { name: "Addresses" })
  await user.clear(addresses)
  await user.type(addresses, "192.0.2.11")
  await user.click(within(form).getByRole("button", { name: "Done" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the form closed"))
  // Remove phone, which stays struck out with Undo.
  await user.click(screen.getByRole("button", { name: "Actions of phone" }))
  await user.click(await screen.findByRole("menuitem", { name: "Remove" }))
  const question = await screen.findByRole("alertdialog")
  shows(["devices.removeDeviceLine"])
  await user.click(within(question).getByRole("button", { name: "Remove" }))
  await screen.findByRole("button", { name: "Undo" })
  // Review and save.
  await user.click(screen.getByRole("button", { name: "Review and save" }))
  const review = await screen.findByRole("dialog")
  shows(["devices.reviewAbout"])
  await user.click(within(review).getByRole("button", { name: "Save changes" }))
  await waitFor(() => assert.equal(calls.filter((call) => call.init.method === "PATCH").length, 1))
  const patch = calls.find((call) => call.init.method === "PATCH")
  assert.equal(patch?.url, "/api/clients")
  assert.deepEqual(JSON.parse(String(patch?.init.body)), {
    client: [
      { name: "laptop", addresses: ["192.0.2.11"], group: "kids" },
      { name: "tv", addresses: ["192.0.2.30"] },
    ],
  })
  assert.equal(
    calls.some((call) => call.init.method === "PUT"),
    false,
    "the page never sends the file as text",
  )
})

test("60 devices show the pager, and a change on another page shows the line of its page", async () => {
  const user = userEvent.setup()
  mount(MANY)
  await screen.findByRole("button", { name: "Actions of device-1" })
  shows(["devices.pages.label", "devices.pages.size", "pages.previous", "pages.next"])
  await user.click(screen.getByRole("button", { name: "Next" }))
  await user.click(await screen.findByRole("button", { name: "Actions of device-55" }))
  await user.click(await screen.findByRole("menuitem", { name: "Remove" }))
  await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Remove" }))
  await screen.findByRole("button", { name: "Undo" })
  await user.click(screen.getByRole("button", { name: "Previous" }))
  await screen.findByRole("button", { name: "Actions of device-1" })
  shows(["devices.pages.changed_one"])
  assert.equal(screen.queryByRole("button", { name: "Go to page 2" }) !== null, true)
})

test("the pager of 60 devices says the place of its page, and turns off the move past each end", async () => {
  const user = userEvent.setup()
  mount(MANY)
  await screen.findByRole("button", { name: "Actions of device-1" })
  const nav = screen.getByRole("navigation", { name: word("devices.pages.label") })
  const off = (name: string) => within(nav).getByRole("button", { name }).getAttribute("aria-disabled")
  assert.equal(nav.querySelector("[aria-live]")?.textContent, "1–50 of 60")
  assert.deepEqual([off("Previous"), off("Next")], ["true", "false"])
  assert.equal(within(nav).queryByRole("button", { name: word("pages.first") }) === null, true)
  await user.click(within(nav).getByRole("button", { name: "Next" }))
  await screen.findByRole("button", { name: "Actions of device-51" })
  assert.equal(nav.querySelector("[aria-live]")?.textContent, "51–60 of 60")
  assert.deepEqual([off("Previous"), off("Next")], ["false", "true"])
  // A new size keeps the first device of the page on the screen. At 25 a page, device-51 opens
  // page 3, and at 50 a page it is on page 2, not on the first page.
  const size = async (count: string) => {
    await user.click(within(nav).getByRole("combobox", { name: word("devices.pages.size") }))
    await user.click(await screen.findByRole("option", { name: count }))
  }
  await size("25")
  await waitFor(() => assert.equal(nav.querySelector("[aria-live]")?.textContent, "51–60 of 60"))
  assert.deepEqual([off("Previous"), off("Next")], ["false", "true"])
  await size("50")
  await waitFor(() => assert.equal(nav.querySelector("[aria-live]")?.textContent, "51–60 of 60"))
  assert.deepEqual([off("Previous"), off("Next")], ["false", "true"])
  await size("100")
  await waitFor(() => assert.equal(nav.querySelector("[aria-live]")?.textContent, "1–60 of 60"))
  assert.deepEqual([off("Previous"), off("Next")], ["true", "true"])
})

test("a viewer of a file with no device gets the words of a viewer and no Add a device", async () => {
  session.role = "viewer"
  try {
    mount([])
    await screen.findByText(word("devices.unnamed"))
    shows(["devices.unnamedViewer"])
    assert.equal(screen.queryByRole("button", { name: "Add a device" }) === null, true)
  } finally {
    session.role = "admin"
  }
})

test("a viewer gets a menu of a device with only Search lists for this device", async () => {
  const user = userEvent.setup()
  session.role = "viewer"
  try {
    mount([LAPTOP])
    await user.click(await screen.findByRole("button", { name: "Actions of laptop" }))
    const items = await screen.findAllByRole("menuitem")
    assert.deepEqual(
      items.map((item) => item.textContent),
      ["Search lists for this device"],
    )
  } finally {
    session.role = "admin"
  }
})

test("a group that a device is in cannot be removed, and the page sends nothing", async () => {
  const user = userEvent.setup()
  const calls = mount([LAPTOP])
  await user.click(await screen.findByRole("tab", { name: /^Groups/ }))
  await user.click(await screen.findByRole("button", { name: "Actions of kids" }))
  await user.click(await screen.findByRole("menuitem", { name: "Remove" }))
  const dialog = await screen.findByRole("alertdialog")
  assert.equal(within(dialog).getByRole("heading").textContent, "kids still has 1 device")
  await user.click(within(dialog).getByRole("button", { name: "Close" }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true, "the dialog closed"))
  // The group stays, with its menu and no Undo, and the draft holds no change.
  assert.equal(screen.queryByRole("button", { name: "Actions of kids" }) !== null, true)
  assert.equal(screen.queryByRole("button", { name: "Undo" }) === null, true)
  assert.equal(screen.queryByRole("button", { name: "Review and save" }) === null, true)
  assert.equal(
    calls.some((call) => call.init.method !== "GET"),
    false,
  )
})

test("a removed device whose group the draft removed too has no Undo", async () => {
  const user = userEvent.setup()
  mount([LAPTOP])
  const remove = async (menu: string) => {
    await user.click(await screen.findByRole("button", { name: menu }))
    await user.click(await screen.findByRole("menuitem", { name: "Remove" }))
    await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Remove" }))
    await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true, "the question closed"))
  }
  await remove("Actions of laptop")
  await user.click(screen.getByRole("tab", { name: /^Groups/ }))
  await remove("Actions of kids")
  // kids can come back with its Undo, and laptop cannot while its group is gone.
  await screen.findByRole("button", { name: "Undo" })
  await user.click(screen.getByRole("tab", { name: /^Devices/ }))
  const row = (await screen.findByText("laptop")).closest("tbody")
  assert.ok(row, "laptop has no row")
  assert.equal(within(row).queryByRole("button", { name: "Undo" }) === null, true)
  assert.equal((row.textContent ?? "").includes("removed"), true)
})

test("a group on many lists shows their count, and the popup of the count has the names", async () => {
  const user = userEvent.setup()
  const lists = ["ads", "trackers", "malware", "gambling"]
  mount([LAPTOP], lists)
  await user.click(await screen.findByRole("tab", { name: /^Groups/ }))
  const count = await screen.findByRole("button", { name: "All 4 lists" })
  assert.equal((document.body.textContent ?? "").includes("gambling"), false)
  await user.click(count)
  assert.equal((await screen.findByText(lists.join(", "))).textContent, lists.join(", "))
})

test("a click on the row of a device or a group opens its form, for a writer only", async () => {
  const user = userEvent.setup()
  mount([LAPTOP, PHONE])
  await user.click(await screen.findByRole("button", { name: "Edit laptop" }))
  await user.click(within(await screen.findByRole("dialog")).getByRole("button", { name: word("feedback.cancel") }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
  await user.click(screen.getByRole("tab", { name: /^Groups/ }))
  const row = (await screen.findByRole("button", { name: "Edit kids" })).closest("tr")
  assert.ok(row)
  const cells = within(row).getAllByRole("cell")
  const blocking = cells[2]
  assert.ok(blocking)
  await user.click(blocking)
  assert.equal((await screen.findByRole("dialog")).textContent?.includes("kids"), true)
})
