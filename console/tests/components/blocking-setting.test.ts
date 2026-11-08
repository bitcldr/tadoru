// The top bar while the setting enabled = false of blocking.toml turns
// blocking off (docs/07-parity/03-blocklists.md, "The setting Blocking and the
// top bar"). The tests run no browser, so they read the source.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { ROOT } from "../helpers.ts"

const SETTING = readFileSync(`${ROOT}/components/shell/blocking-setting.tsx`, "utf8")
const SWITCH = readFileSync(`${ROOT}/components/shell/blocking-switch.tsx`, "utf8")

// Under 640 px the bar shows the icon alone, as the switch does.
test("both words of the bar are only for screen readers under 640 px", () => {
  assert.match(SETTING, /className="text-ochre max-sm:sr-only">\{t\("blocking\.off"\)\}/)
  assert.match(SETTING, /className="text-muted-foreground text-xs max-sm:sr-only">\{t\("blocking\.settingOff"\)\}/)
})

test("the popover fits a screen of 360 px, and scrolls inside where it is taller than the screen", () => {
  const content = SETTING.slice(SETTING.indexOf("<PopoverContent"), SETTING.indexOf("<PopoverHeader"))
  for (const name of ["w-80", "max-w-(--available-width)", "max-h-(--available-height)", "overflow-y-auto"]) {
    assert.ok(content.includes(name), name)
  }
})

// "Open the setting" moves to the settings form, which gives the focus to the
// field. So the close of the popover does not give it back to the trigger,
// and the next open clears the mark, as the search box does.
test("after Open the setting, the popover gives no focus back to its trigger", () => {
  assert.match(SETTING, /finalFocus=\{\(\) => !leaving\.current\}/)
  assert.match(SETTING, /onClick=\{\(\) => \{\s*leaving\.current = true\s*setOpen\(false\)/)
  assert.match(SETTING, /if \(next\) leaving\.current = false/)
  assert.match(SETTING, /<Popover open=\{open\} onOpenChange=\{onOpenChange\}>/)
  assert.match(SETTING, /to="\/settings\/blocking\/"\s*search=\{\{ setting: "enabled" \}\}/)
})

test("only a writer with the switch off too gets Turn the switch on", () => {
  assert.match(SETTING, /const canTurnOn = writer && shown\.inner\.kind === "off"/)
  assert.match(SETTING, /\{canTurnOn \? \(\s*<Button[^>]*disabled=\{busy\}/)
})

// The answer of the PUT gives the kind of the toast. After a change that
// leaves the setting off, the focus goes to the button of the bar.
test("the switch shows the info toast of the answer, and gives the focus to the button of the setting", () => {
  assert.match(SWITCH, /const \{ phrase, kind \} = changedPhrase\(next, result\.data\)/)
  assert.match(SWITCH, /const show = kind === "info" \? info : saved/)
  assert.match(SWITCH, /kind === "setting-off" \? settingButton\.current/)
  assert.match(SWITCH, /<SwitchSettingOff[^>]*trigger=\{settingButton\}/)
})
