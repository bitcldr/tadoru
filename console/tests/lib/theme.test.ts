import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"
import { runInNewContext } from "node:vm"

import { parseTheme, shownTheme, type ThemeWindow, themeStore } from "../../lib/theme.ts"
import { ROOT, usesWebStorage } from "../helpers.ts"

const SCRIPT = readFileSync(join(ROOT, "public/theme.js"), "utf8")

// Runs public/theme.js on a stand-in of the browser, and gives the classes
// and the color-scheme that it set on <html>.
function runScript(saved: string | null | Error, systemDark: boolean): { classes: string[]; colorScheme: string } {
  const classes = new Set(["font", "light"])
  const root = {
    classList: {
      add: (name: string) => classes.add(name),
      remove: (...names: string[]) => names.forEach((name) => classes.delete(name)),
    },
    style: { colorScheme: "" },
  }
  runInNewContext(SCRIPT, {
    localStorage: {
      getItem: (key: string) => {
        if (saved instanceof Error) throw saved
        return key === "theme" ? saved : null
      },
    },
    matchMedia: (query: string) => ({ matches: query === "(prefers-color-scheme: dark)" && systemDark }),
    document: { documentElement: root },
  })
  return { classes: [...classes], colorScheme: root.style.colorScheme }
}

test("parseTheme keeps light, dark and system, and reads any other value as system", () => {
  assert.equal(parseTheme("light"), "light")
  assert.equal(parseTheme("dark"), "dark")
  assert.equal(parseTheme("system"), "system")
  assert.equal(parseTheme(null), "system")
  assert.equal(parseTheme("Dark"), "system")
  assert.equal(parseTheme(""), "system")
})

test("shownTheme gives the choice, and for system the theme of the operating system", () => {
  assert.equal(shownTheme("light", true), "light")
  assert.equal(shownTheme("dark", false), "dark")
  assert.equal(shownTheme("system", true), "dark")
  assert.equal(shownTheme("system", false), "light")
})

test("public/theme.js sets the class and the color-scheme that lib/theme.ts gives", () => {
  for (const saved of ["light", "dark", "system", null, "blue"]) {
    for (const systemDark of [false, true]) {
      const shown = shownTheme(parseTheme(saved), systemDark)
      const other = shown === "dark" ? "light" : "dark"
      const { classes, colorScheme } = runScript(saved, systemDark)
      assert.ok(classes.includes(shown), `${saved}, system dark ${systemDark}`)
      assert.ok(!classes.includes(other), `${saved}, system dark ${systemDark}`)
      assert.ok(classes.includes("font"), "the script keeps the other classes")
      assert.equal(colorScheme, shown)
    }
  }
})

test("public/theme.js follows the system when the browser refuses web storage", () => {
  const refused = new Error("SecurityError")
  assert.equal(runScript(refused, true).colorScheme, "dark")
  assert.equal(runScript(refused, false).colorScheme, "light")
})

// ADR-017: no style attribute. The script sets style.colorScheme instead.
test("public/theme.js writes no style attribute", () => {
  assert.doesNotMatch(SCRIPT, /setAttribute/)
})

test("the storage scan allows only the key theme, and only in lib/theme.ts", () => {
  const file = join("lib", "theme.ts")
  const read = 'const value = win.localStorage.getItem("theme")'
  const write = 'win.localStorage.setItem("theme", theme)'
  const type = 'localStorage: Pick<Storage, "getItem" | "setItem">'
  assert.equal(usesWebStorage(file, `${type}\n${read}\n${write}`), false)
  assert.equal(usesWebStorage(file, `${type}\n${type}`), true)
  assert.equal(usesWebStorage(file, 'localStorage.getItem("token")'), true)
  assert.equal(usesWebStorage(file, 'localStorage.setItem("themes", "x")'), true)
  assert.equal(usesWebStorage(file, "const store = localStorage"), true)
  assert.equal(usesWebStorage(file, 'sessionStorage.getItem("theme")'), true)
  assert.equal(usesWebStorage(join("contexts", "theme.tsx"), read), true)
  assert.equal(usesWebStorage(join("lib", "theme.tsx"), write), true)
  assert.equal(usesWebStorage(join("contexts", "session.tsx"), "// localStorage holds nothing"), false)
})

// A stand-in of the browser for themeStore. refuse makes setItem throw, as a
// browser that refuses web storage does.
function fakeWindow(saved: string | null = null) {
  const stored = new Map<string, string>(saved === null ? [] : [["theme", saved]])
  const storage = new Set<() => void>()
  const media = new Set<() => void>()
  const classes = new Set<string>()
  const fake = {
    refuse: false,
    dark: false,
    storage,
    media,
    classes,
    localStorage: {
      getItem: (key: string) => stored.get(key) ?? null,
      setItem: (key: string, value: string) => {
        if (fake.refuse) throw new Error("SecurityError")
        stored.set(key, value)
      },
    },
    matchMedia: () => ({
      get matches() {
        return fake.dark
      },
      addEventListener: (_: string, listener: () => void) => media.add(listener),
      removeEventListener: (_: string, listener: () => void) => media.delete(listener),
    }),
    addEventListener: (_: string, listener: () => void) => storage.add(listener),
    removeEventListener: (_: string, listener: () => void) => storage.delete(listener),
    document: {
      documentElement: {
        classList: {
          add: (name: string) => classes.add(name),
          remove: (...names: string[]) => names.forEach((name) => classes.delete(name)),
        },
        style: { colorScheme: "" },
      },
    },
    stored,
  }
  return fake
}

function storeOn(fake: ReturnType<typeof fakeWindow>) {
  return themeStore(fake as unknown as ThemeWindow)
}

test("themeStore keeps a choice that the browser refuses in memory, and tells the listeners", () => {
  const fake = fakeWindow("light")
  const store = storeOn(fake)
  let calls = 0
  store.subscribe(() => calls++)
  fake.refuse = true
  store.choose("dark")
  assert.equal(store.read(), "dark")
  assert.equal(fake.stored.get("theme"), "light")
  assert.equal(calls, 1)
})

test("themeStore reads the key again after a choice that the browser keeps", () => {
  const fake = fakeWindow()
  const store = storeOn(fake)
  fake.refuse = true
  store.choose("dark")
  fake.refuse = false
  store.choose("light")
  assert.equal(fake.stored.get("theme"), "light")
  fake.stored.set("theme", "system")
  assert.equal(store.read(), "system")
})

test("themeStore reads the key again on a storage event, and tells the listeners", () => {
  const fake = fakeWindow("light")
  const store = storeOn(fake)
  const seen: string[] = []
  store.subscribe(() => seen.push(store.read()))
  fake.stored.set("theme", "dark")
  for (const listener of fake.storage) listener()
  assert.deepEqual(seen, ["dark"])
})

test("themeStore tells the listeners on a change of the system theme, and stops on unsubscribe", () => {
  const fake = fakeWindow()
  const store = storeOn(fake)
  let calls = 0
  const stop = store.subscribe(() => calls++)
  for (const listener of fake.media) listener()
  assert.equal(calls, 1)
  stop()
  assert.equal(fake.storage.size, 0)
  assert.equal(fake.media.size, 0)
  store.choose("dark")
  assert.equal(calls, 1)
})

test("themeStore shows the theme that public/theme.js shows", () => {
  for (const saved of ["light", "dark", "system", null]) {
    for (const dark of [false, true]) {
      const fake = fakeWindow(saved)
      fake.dark = dark
      fake.classes.add("light")
      fake.classes.add("dark")
      storeOn(fake).show()
      const script = runScript(saved, dark)
      assert.deepEqual(
        [...fake.classes],
        script.classes.filter((name) => name !== "font"),
      )
      assert.equal(fake.document.documentElement.style.colorScheme, script.colorScheme)
    }
  }
})
