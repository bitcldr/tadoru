import { useTranslation } from "react-i18next"

import { settingLabelKey } from "@/features/history/setting-label"

// The words of a setting, such as "Retries after a failure". `withKey` adds the name of the setting in
// the file in gray, for a user who edits the file. A setting with no words shows its name alone.
export function SettingName({ file, setting, withKey = false }: { file: string; setting: string; withKey?: boolean }) {
  const { t, i18n } = useTranslation()
  const key = settingLabelKey(file, setting, (name) => i18n.exists(name))
  if (key === null) return <span className="font-mono text-[0.9em]">{setting}</span>
  return (
    <>
      {t(key)}
      {withKey ? <span className="text-muted-foreground font-mono text-[0.9em] font-normal"> {setting}</span> : null}
    </>
  )
}
