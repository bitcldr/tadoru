// A copy of the tables "Words on the screen" of the design page "The This Node Page" of the
// console. The design leaves this repository (decision 918), so the tests read no page of it. A
// change of the table changes the design page, this copy and common.json together. Each row is a
// key of common.json and its English text.
export const THIS_NODE_WORDS: readonly (readonly [string, string])[] = [
  ["settings.node.title", "This node"],
  ["settings.node.file", "node.toml of this node"],
  ["settingsSections.node.identity", "Name"],
  ["settingsSections.node.listeners", "Listeners"],
  ["settingsSections.node.whoCanAsk", "Who can ask"],
  ["settingsSections.node.proxy", "Behind a proxy"],
  ["settingsSections.node.encrypted", "Encrypted DNS"],
  ["settingsSections.node.acme", "Certificates (ACME)"],
  ["settingsSections.node.logging", "Logging and metrics"],
  ["settingsSections.node.clock", "Clock"],
  ["settingsSections.node.diskAndApi", "Disk and API"],
  ["settingsTabs.node.listening", "Listening"],
  ["settingsTabs.node.encryption", "Encryption"],
  ["settingsTabs.node.loggingAndClock", "Logging and clock"],
  ["settingsTabs.node.diskAndApi", "Disk and API"],
]
