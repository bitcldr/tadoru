// Text meets WCAG 2.1 AA contrast in both themes (03-design-system.md, "The
// quality floor"): at least 4.5:1 for normal text. The three state colors are
// text on many pages, so these tests read their values and the values of each
// surface under them from app/globals.css, and compute each ratio. The tests
// run no browser, so they mix a tint as the browser does.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { relative } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

const FLOOR = 4.5

// The text colors that stand on every surface: the three states and the gray
// of secondary text.
const TEXTS = ["pine", "ochre", "crimson", "muted-foreground"] as const
type Text = (typeof TEXTS)[number] | "foreground"

// The surfaces that such text stands on: the page and the panel, a card, a
// popover with a drawer and a sheet, a muted box or the hover of a row, a
// focused item of a menu, a secondary button, and the sidebar.
const SURFACES = ["background", "card", "popover", "muted", "accent", "secondary", "sidebar"] as const
type Surface = (typeof SURFACES)[number]

// A tint of a state color, such as bg-ochre/10, the surfaces it lies on, and
// the text colors that stand on it in the code. A new tint in the code needs
// its row here, and a new text color in a tint needs its place in `texts`
// (the scan below finds a new tint).
const TINTS: readonly {
  state: "pine" | "ochre" | "crimson"
  percent: number
  over: readonly Surface[]
  texts: readonly Text[]
}[] = [
  // The contract line in the panel and the line of a new token on the setup
  // page, both in plain text.
  { state: "ochre", percent: 10, over: ["background", "card", "popover"], texts: ["foreground"] },
  // The refused row of the review of records, in a drawer: the refusal in
  // crimson, the labels of the record and the detail in gray, the record and
  // its verb in plain text.
  {
    state: "crimson",
    percent: 5,
    over: ["background", "card", "popover"],
    texts: ["crimson", "muted-foreground", "foreground"],
  },
]

type Rgb = readonly [number, number, number]
type Theme = "light" | "dark"

const css = readFileSync(new URL("../../app/globals.css", import.meta.url), "utf8")

// The custom properties of one rule of the style sheet, such as :root.
function propertiesOf(selector: string): Map<string, string> {
  const start = css.indexOf(`\n${selector} {`)
  assert.ok(start >= 0, `globals.css has no rule ${selector}`)
  const body = css.slice(start, css.indexOf("\n}", start))
  return new Map([...body.matchAll(/^\s*--([\w-]+):\s*([^;]+);/gm)].map(([, name, value]) => [name ?? "", value ?? ""]))
}

const ROOT_PROPERTIES = propertiesOf(":root")
const THEMES: Readonly<Record<Theme, Map<string, string>>> = {
  light: ROOT_PROPERTIES,
  dark: new Map([...ROOT_PROPERTIES, ...propertiesOf(".dark")]),
}

const toLinear = (channel: number) => (channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4)
const toGamma = (channel: number) => (channel <= 0.0031308 ? 12.92 * channel : 1.055 * channel ** (1 / 2.4) - 0.055)

// The sRGB of oklch(L C H), from the matrices of OKLab (Björn Ottosson).
function fromOklch(lightness: number, chroma: number, hueDegrees: number): Rgb {
  const hue = (hueDegrees * Math.PI) / 180
  const a = chroma * Math.cos(hue)
  const b = chroma * Math.sin(hue)
  const l = (lightness + 0.3963377774 * a + 0.2158037573 * b) ** 3
  const m = (lightness - 0.1055613458 * a - 0.0638541728 * b) ** 3
  const s = (lightness - 0.0894841775 * a - 1.291485548 * b) ** 3
  const linear = [
    4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
    -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
    -0.0041960863 * l - 0.7034186147 * m + 1.707614701 * s,
  ] as const
  return [toGamma(linear[0]), toGamma(linear[1]), toGamma(linear[2])]
}

// A color of the style sheet: #rrggbb, or oklch(L C H) with no alpha.
function parseColor(value: string): Rgb {
  const hex = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(value)
  if (hex) {
    const [, red = "", green = "", blue = ""] = hex
    return [red, green, blue].map((pair) => Number.parseInt(pair, 16) / 255) as unknown as Rgb
  }
  const oklch = /^oklch\(([\d.]+) ([\d.]+) ([\d.]+)\)$/.exec(value)
  assert.ok(oklch, `the test cannot read the color ${value}`)
  const [, lightness = "", chroma = "", hue = ""] = oklch
  return fromOklch(Number(lightness), Number(chroma), Number(hue))
}

function colorOf(theme: Theme, name: string): Rgb {
  const value = THEMES[theme].get(name)
  assert.ok(value, `globals.css gives no --${name} in the ${theme} theme`)
  return parseColor(value)
}

// Relative luminance and contrast ratio, as WCAG 2.1 defines them.
function luminance([red, green, blue]: Rgb): number {
  return 0.2126 * toLinear(red) + 0.7152 * toLinear(green) + 0.0722 * toLinear(blue)
}

function contrast(one: Rgb, other: Rgb): number {
  const [light, dark] = [luminance(one), luminance(other)].sort((a, b) => b - a)
  return ((light ?? 0) + 0.05) / ((dark ?? 0) + 0.05)
}

// A tint of Tailwind, such as bg-ochre/10, is the color at 10 percent alpha.
// The browser lays it on the surface under it in the sRGB of the screen, with
// eight bits for the alpha and for each channel. Chrome draws bg-ochre/10 on
// white one step darker than the exact mix. So the test takes the alpha one
// step up, and rounds each channel toward the text, which can only lower the
// ratio.
function tint(color: Rgb, percent: number, surface: Rgb, text: Rgb): Rgb {
  const share = Math.ceil((percent / 100) * 255) / 255
  return color.map((channel, index) => {
    const mixed = (share * channel + (1 - share) * (surface[index] ?? 0)) * 255
    return ((text[index] ?? 0) * 255 < mixed ? Math.floor(mixed) : Math.ceil(mixed)) / 255
  }) as unknown as Rgb
}

// The alpha of a class of Tailwind: /10, /[0.1] or /(--alpha).
const ALPHA = String.raw`\/(\d+|\[[^\]]+\]|\([^)]+\))`

// Each tint of a state color in the code, such as "ochre/10".
function tintsIn(code: string): string[] {
  return [...code.matchAll(new RegExp(String.raw`\bbg-(pine|ochre|crimson)${ALPHA}`, "g"))].map(
    ([, state, alpha]) => `${state}/${alpha}`,
  )
}

// Each state text or gray text with an alpha, such as text-ochre/80.
function fadedTextIn(code: string): string[] {
  return [...code.matchAll(new RegExp(String.raw`\btext-(pine|ochre|crimson|muted-foreground)${ALPHA}`, "g"))].map(
    ([found]) => found,
  )
}

// Each opacity class that fades text, such as opacity-60 on a row: it fades
// each child too, so the text under it can drop below the floor. Three uses
// fade no text that the floor covers: opacity-0 and opacity-100, a class under
// the variant disabled: or aria-disabled:, which marks a control that is off
// (WCAG 1.4.3 leaves it out), and a class on a tag with aria-hidden="true",
// which is an icon.
function fadingOpacityIn(code: string): string[] {
  const found: string[] = []
  for (const match of code.matchAll(/(?<![\w-])((?:[\w-]+:)*)opacity-(\d+|\[[^\]]+\]|\([^)]+\))/g)) {
    const [whole, variants = "", value] = match
    if (value === "0" || value === "100") continue
    if (/(^|:)(aria-)?disabled:/.test(variants)) continue
    const tag = code.slice(code.lastIndexOf("<", match.index), match.index)
    if (tag.includes('aria-hidden="true"')) continue
    found.push(whole)
  }
  return found
}

test("the math gives the known ratios of WCAG", () => {
  assert.equal(contrast(parseColor("#000000"), parseColor("#ffffff")), 21)
  assert.equal(contrast(parseColor("oklch(1 0 0)"), parseColor("#ffffff")), 1)
  // #767676 is the lightest gray that passes on white, at 4.54:1.
  assert.equal(contrast(parseColor("#767676"), parseColor("#ffffff")).toFixed(2), "4.54")
  // The light ochre of the first design, 4.24:1 on white, which failed the floor.
  assert.equal(contrast(parseColor("#a86f12"), parseColor("#ffffff")).toFixed(2), "4.24")
  // oklch(0.97 0 0), the light muted, is the gray #f5f5f5.
  assert.deepEqual(
    parseColor("oklch(0.97 0 0)").map((channel) => Math.round(channel * 255)),
    [245, 245, 245],
  )
})

for (const theme of ["light", "dark"] as const) {
  for (const name of TEXTS) {
    test(`the ${theme} ${name} meets ${FLOOR}:1 on each surface`, () => {
      const text = colorOf(theme, name)
      for (const surface of SURFACES) {
        const ratio = contrast(text, colorOf(theme, surface))
        assert.ok(ratio >= FLOOR, `${theme} ${name} on ${surface} is ${ratio.toFixed(2)}:1`)
      }
    })
  }

  for (const { state, percent, over, texts } of TINTS) {
    test(`each ${theme} text on bg-${state}/${percent} meets ${FLOOR}:1`, () => {
      for (const name of texts) {
        const text = colorOf(theme, name)
        for (const surface of over) {
          const ratio = contrast(text, tint(colorOf(theme, state), percent, colorOf(theme, surface), text))
          assert.ok(
            ratio >= FLOOR,
            `${theme} ${name} on bg-${state}/${percent} over ${surface} is ${ratio.toFixed(2)}:1`,
          )
        }
      }
    })
  }
}

const checkedFiles = () =>
  sourceFiles().filter((path) => /\.tsx?$/.test(path) && !relative(ROOT, path).startsWith("components/ui/"))

test("each tint of a state color in the code has its row, and no state or gray text has an alpha", () => {
  const files = checkedFiles()
  assert.ok(files.length > 0, "the test found no source file")
  const known = new Set(TINTS.map(({ state, percent }) => `${state}/${percent}`))
  for (const path of files) {
    const code = readFileSync(path, "utf8")
    for (const found of tintsIn(code)) {
      assert.ok(known.has(found), `${relative(ROOT, path)} has bg-${found}, which TINTS lacks`)
    }
    assert.deepEqual(
      fadedTextIn(code),
      [],
      `${relative(ROOT, path)} has text with an alpha that the test does not check`,
    )
  }
})

test("no opacity class fades text", () => {
  for (const path of checkedFiles()) {
    assert.deepEqual(fadingOpacityIn(readFileSync(path, "utf8")), [], `${relative(ROOT, path)} fades text`)
  }
})

test("the scans find each way to write a tint, an alpha and an opacity", () => {
  assert.deepEqual(tintsIn('className="bg-ochre/10 bg-crimson/[0.05] bg-pine/(--alpha) bg-muted/50"'), [
    "ochre/10",
    "crimson/[0.05]",
    "pine/(--alpha)",
  ])
  assert.deepEqual(fadedTextIn('className="text-crimson/80 text-muted-foreground/[0.7] text-ochre"'), [
    "text-crimson/80",
    "text-muted-foreground/[0.7]",
  ])
  assert.deepEqual(
    fadingOpacityIn(
      [
        '<tbody aria-busy={waits} className={`border-b ${waits ? "opacity-60" : ""}`}>',
        '<p className="text-ochre hover:opacity-[0.8]">',
        '<Arrow aria-hidden="true" className={`size-3.5 ${active ? "" : "opacity-40"}`} />',
        '<Button className="aria-disabled:opacity-50 sm:mt-7">',
        '<RadioGroupItem className="absolute size-px opacity-0" />',
      ].join("\n"),
    ),
    ["opacity-60", "hover:opacity-[0.8]"],
  )
})
