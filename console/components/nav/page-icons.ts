import {
  RiBroadcastLine,
  RiComputerLine,
  RiDashboardLine,
  RiDatabase2Line,
  RiFileSearchLine,
  RiFileList3Line,
  RiFilter3Line,
  RiForbidLine,
  RiGlobalLine,
  RiHistoryLine,
  RiKey2Line,
  RiListCheck2,
  RiLockLine,
  RiLoginBoxLine,
  RiNodeTree,
  RiPulseLine,
  RiQuestionAnswerLine,
  RiServerLine,
  RiSettings3Line,
  RiShieldLine,
  RiTeamLine,
  RiTerminalBoxLine,
  RiToolsLine,
  type RemixiconComponentType,
} from "@remixicon/react"

import type { GroupLabel, PagePath } from "@/lib/navigation"

// The icon of each page, by path, for the sidebar and every other place that
// names a page with its icon, such as the welcome panel of the login page.
// Icons stay out of lib/navigation.ts, so the tests of the navigation do not
// load React. The type needs one icon for each page of the navigation.
export const PAGE_ICONS: Record<PagePath, RemixiconComponentType> = {
  "/": RiDashboardLine,
  "/queries/": RiFileList3Line,
  "/cache/": RiDatabase2Line,
  "/logs/": RiTerminalBoxLine,
  "/blocklists/": RiForbidLine,
  "/rules/": RiListCheck2,
  "/devices/": RiComputerLine,
  "/zones/": RiNodeTree,
  "/settings/keys/": RiKey2Line,
  "/tools/search-lists/": RiFileSearchLine,
  "/tools/dns-client/": RiQuestionAnswerLine,
  "/settings/dns/": RiGlobalLine,
  "/settings/node/": RiServerLine,
  "/settings/blocking/": RiShieldLine,
  "/settings/accounts/": RiTeamLine,
  "/settings/sign-in/": RiLoginBoxLine,
  "/settings/secrets/": RiLockLine,
  "/settings/audit/": RiHistoryLine,
}

// The icon of each group of the sidebar, by its label.
export const GROUP_ICONS: Record<GroupLabel, RemixiconComponentType> = {
  "nav.monitor": RiPulseLine,
  "nav.filter": RiFilter3Line,
  "nav.serve": RiBroadcastLine,
  "nav.tools": RiToolsLine,
  "nav.settings": RiSettings3Line,
}
