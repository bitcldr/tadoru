import { SettingsForm } from "@/components/settings/form"
import { BLOCKING_SCOPE } from "@/lib/settings/blocking"

// The single settings of blocking.toml. The Blocklists and Rules pages
// change its four lists (ADR-040).
export default function BlockingPage() {
  return <SettingsForm file="blocking" scope={BLOCKING_SCOPE} />
}
