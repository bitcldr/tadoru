// The fold of the sidebar to a rail of icons (decision 319, ADR-068): the
// tooltips of the rail, the button of the top bar, Ctrl+B, and the cookie
// that keeps the choice. The tests run no browser, so the parts of React come
// from the source. The design is in docs/01-foundation/01-shell.md.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { opensSearch } from "../../lib/places/shortcut.ts"
import { SIDEBAR_COOKIE_NAME, sidebarOpenFromCookie } from "../../lib/sidebar-state.ts"
import { english, ROOT, wordsTable } from "../helpers.ts"

const SHELL = "docs/01-foundation/01-shell.md"
const sourceOf = (file: string) => readFileSync(`${ROOT}/${file}`, "utf8")
const PRIMITIVE = sourceOf("components/ui/sidebar.tsx")

// The value of a constant of the primitive, such as SIDEBAR_KEYBOARD_SHORTCUT.
function primitiveConstant(name: string): string | undefined {
  return PRIMITIVE.match(new RegExp(`const ${name} = "([^"]*)"`))?.[1]
}

test("on a wide screen the sidebar folds to icons, and the rail stays in reach", () => {
  const source = sourceOf("components/shell/sidebar.tsx")
  assert.match(source, /<Sidebar variant="inset" collapsible="icon">/)
  assert.doesNotMatch(source, /offcanvas/)
  // The rail stays on the screen, so its links stay in the Tab order.
  assert.doesNotMatch(source, /\binert\b/)
  // A rail that is taller than the window scrolls.
  assert.match(source, /<SidebarContent className="group-data-\[collapsible=icon\]:overflow-y-auto">/)
})

test("on the rail, a faded group label lets a click through to the icon above it", () => {
  // The primitive slides the label up over the icon above it (-mt-8) and fades it out.
  assert.match(PRIMITIVE, /group-data-\[collapsible=icon\]:-mt-8 group-data-\[collapsible=icon\]:opacity-0/)
  const source = sourceOf("components/shell/sidebar.tsx")
  assert.match(
    source,
    /<SidebarGroupLabel className="group-data-\[collapsible=icon\]:pointer-events-none">\s*\{t\(group\.label\)\}/,
  )
  // The name of the group stays for a screen reader: no invisible, hidden or sr-only.
  assert.doesNotMatch(source, /<SidebarGroupLabel className="[^"]*\b(invisible|hidden|sr-only)\b/)
})

test("on the rail, the icons have the same room on each side", () => {
  // The primitive gives the panel a left margin of 0.5rem when the sidebar is collapsed. The
  // frame takes it away for the rail, with one more variant, so its rule wins.
  assert.match(PRIMITIVE, /md:peer-data-\[variant=inset\]:peer-data-\[state=collapsed\]:ml-2/)
  assert.match(
    sourceOf("components/shell/dashboard-frame.tsx"),
    /<SidebarInset className="md:peer-data-\[variant=inset\]:peer-data-\[state=collapsed\]:peer-data-\[collapsible=icon\]:ml-0">/,
  )
})

test("each page of the rail and the help link give their name as a tooltip", () => {
  const source = sourceOf("components/shell/sidebar.tsx")
  assert.match(source, /isActive=\{current\}\s*tooltip=\{t\(item\.label\)\}/)
  // The current page keeps its mark for a screen reader too.
  assert.match(source, /aria-current=\{current \?/)
  // The tooltip of "Help" carries the arrow of a new tab, hidden from a screen reader, which
  // hears "(opens in a new tab)" from the link.
  const help = sourceOf("components/shell/help-link.tsx")
  assert.match(
    help,
    /tooltip=\{\{\s*children: \(\s*<>\s*\{t\("shell\.help"\)\}\s*<RiExternalLinkLine aria-hidden="true"/,
  )
  assert.match(help, /<span className="sr-only">\{` \$\{t\("shell\.newTab"\)\}`\}<\/span>/)
  // The primitive shows the tooltip only on the folded rail, and never in the sheet of a phone.
  assert.match(PRIMITIVE, /hidden=\{state !== "collapsed" \|\| isMobile\}/)
})

test("the folded rail hides the version line", () => {
  const source = sourceOf("components/shell/version-line.tsx")
  const classes = source.match(/<p className="([^"]*)"/)?.[1]?.split(" ") ?? []
  assert.ok(classes.includes("group-data-[collapsible=icon]:hidden"), classes.join(" "))
})

test("the button of the top bar toggles the sidebar, with its name and its state", () => {
  const source = sourceOf("components/shell/top-bar.tsx")
  assert.match(source, /onClick=\{toggleSidebar\}/)
  assert.match(source, /aria-expanded=\{isMobile \? openMobile : open\}/)
  assert.match(source, /<span className="sr-only">\{t\("shell\.toggleSidebar"\)\}<\/span>/)
  const rows = new Map(wordsTable(SHELL))
  assert.equal(rows.get("shell.toggleSidebar"), english("shell.toggleSidebar"))
  // The name says what the button is for, and aria-expanded says its state.
  assert.equal(english("shell.toggleSidebar"), "Sidebar")
})

test("Ctrl+B toggles the sidebar, and it does not open the search box", () => {
  assert.equal(primitiveConstant("SIDEBAR_KEYBOARD_SHORTCUT"), "b")
  const press = {
    key: "b",
    code: "KeyB",
    metaKey: false,
    ctrlKey: true,
    altKey: false,
    shiftKey: false,
    defaultPrevented: false,
    isComposing: false,
    repeat: false,
  }
  assert.equal(opensSearch(press, false), false)
  assert.equal(opensSearch({ ...press, ctrlKey: false, metaKey: true }, true), false)
})

test("the frame reads the cookie that the primitive writes, so a reload keeps the fold", () => {
  assert.equal(primitiveConstant("SIDEBAR_COOKIE_NAME"), SIDEBAR_COOKIE_NAME)
  assert.match(PRIMITIVE, /document\.cookie = `\$\{SIDEBAR_COOKIE_NAME\}=\$\{openState\}; path=\/;/)
  assert.match(
    sourceOf("components/shell/dashboard-frame.tsx"),
    /<SidebarProvider defaultOpen=\{sidebarOpenFromCookie\(document\.cookie\)\}>/,
  )
  // document.cookie gives the pairs of the cookies, with no path or age.
  assert.equal(sidebarOpenFromCookie(`theme=dark; ${SIDEBAR_COOKIE_NAME}=false`), false)
  assert.equal(sidebarOpenFromCookie(`${SIDEBAR_COOKIE_NAME}=true`), true)
})
