// The rules of the leave guard (contexts/unsaved.tsx). count is the number of
// changes that the form of the page has not saved, and 0 means none.

// An address as the router gives it: the path, and the search of the query
// string, whose values are plain text (lib/nav-target.ts).
export type Place = { pathname: string; search: Readonly<Record<string, unknown>> }

// The keys of the query string that only change the view of a page: a tab, a
// range, a filter, a name to look up, a marked revision, a setting that the
// search box opens, a panel of the page of a zone that a link opens, an address that a link gives to a new device, and the
// search, the type, the group, the page and the rows of a page of a table. Any other
// key names what the page edits. A page about one object, such as a zone,
// takes it from the path, /zones/<id>/, so a move to another zone changes the
// path.
const VIEW_KEYS: ReadonlySet<string> = new Set([
  "tab",
  "range",
  "device",
  "name",
  "server",
  "revision",
  "setting",
  "panel",
  "add",
  "q",
  "type",
  "group",
  "page",
  "size",
])

// True when the two addresses show the same thing, maybe in another view.
function sameObject(from: Place, to: Place): boolean {
  if (from.pathname !== to.pathname) return false
  const keys = new Set([...Object.keys(from.search), ...Object.keys(to.search)])
  return [...keys].every((key) => VIEW_KEYS.has(key) || from.search[key] === to.search[key])
}

// True when a move of the router asks "Leave this page?" first: the page
// holds changes, and the move goes to another path, such as another zone, or
// changes a key that is not a view key. A move that changes only a view key, such as a tab or a
// filter, stays on the page, so it does not ask. Back and Forward follow the
// same rule.
export function asksBeforeMove(count: number, from: Place, to: Place): boolean {
  return count > 0 && !sameObject(from, to)
}

// True when the two addresses are the same, view keys included.
export function samePlace(a: Place, b: Place): boolean {
  if (a.pathname !== b.pathname) return false
  const keys = new Set([...Object.keys(a.search), ...Object.keys(b.search)])
  return [...keys].every((key) => a.search[key] === b.search[key])
}

// True when the browser asks before a reload or a close. The browser shows
// its own words, and a page cannot change them.
export function asksBeforeUnload(count: number): boolean {
  return count > 0
}
