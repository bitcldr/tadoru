// A copy of the tables "Words on the screen" of the design page "The Blocking Settings" of the
// console. The design leaves this repository (decision 918), so the tests read no page of it. A
// change of the table changes the design page, this copy and common.json together. Each row is a
// key of common.json and its English text.
export const BLOCKING_SETTINGS_WORDS: readonly (readonly [string, string])[] = [
  ["settings.blocking.title", "Blocking"],
  ["settings.blocking.file", "blocking.toml, shared by every node"],
  ["settingsTabs.blocking.answers", "Answers"],
  ["settingsTabs.blocking.lists", "Lists"],
  ["settingsSections.blocking.enabled", "Blocking"],
  ["settingsSections.blocking.answer", "The answer"],
  ["settingsSections.blocking.alsoBlocks", "What else blocks"],
  ["settingsSections.blocking.never", "Never blocked"],
  ["settingsSections.blocking.reading", "Reading lists"],
  ["settingsSections.blocking.checks", "Checks of a copy"],
  ["settings.list.add", "Add {{entry}}"],
  ["settings.list.change", "Change {{entry}}: {{members}}"],
  ["settings.list.move", "Move {{entry}} from {{from, number}} to {{to, number}}"],
  ["settings.list.remove", "Remove {{entry}}"],
  [
    "settings.list.comments",
    "Comments in blocking.toml stay at their place in the file. After a removal or a move, a comment can sit above another entry. Comments inside an entry are lost.",
  ],
  ["settings.list.file", "File"],
  ["settings.list.setting", "Setting"],
]
