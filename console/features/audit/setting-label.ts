// The words of a setting that a revision changed. The server names a setting as its file does, such as
// max_retries. The settings pages say "Retries after a failure", so the history says it too.

// The files whose settings have a label on the settings pages.
const PAGES: Readonly<Record<string, string>> = {
  "server.toml": "settingsFields.server",
  "node.toml": "settingsFields.node",
  "blocking.toml": "settingsFields.blocking",
  "sign-in.toml": "settingsFields.signIn",
}

// The files with settings of their own pages, such as the lists of Rules and the devices.
const OTHERS: Readonly<Record<string, string>> = {
  "blocking.toml": "revisions.setting.blocking",
  "clients.toml": "revisions.setting.clients",
  "zone.toml": "revisions.setting.zone",
}

// The key of the label of a setting, or null for a setting that the console has no words for. `exists`
// says whether common.json holds a key.
export function settingLabelKey(file: string, setting: string, exists: (key: string) => boolean): string | null {
  const name = file.split("/").pop() ?? file
  const page = PAGES[name]
  const other = OTHERS[name]
  const keys = [page && `${page}.${setting}.label`, other && `${other}.${setting}`]
  return keys.find((key): key is string => typeof key === "string" && exists(key)) ?? null
}
