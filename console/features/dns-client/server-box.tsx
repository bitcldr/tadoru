import { Autocomplete } from "@base-ui/react/autocomplete"
import { RiArrowDownSLine } from "@remixicon/react"
import { useQuery } from "@tanstack/react-query"
import { useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from "@/components/ui/input-group"
import { settingsQuery } from "@/lib/api/settings"
import {
  type KnownServer,
  localServers,
  type Provider,
  serverGroups,
  type ServerGroup,
  serverMatches,
  textChangeOf,
} from "@/features/dns-client/servers"
import { useCan } from "@/hooks/use-can"

type ServerBoxProps = {
  // The id of the input, for its label and for the focus of a refusal.
  id: string
  value: string
  // The text changed, by typing or by the pick of an entry.
  onChange: (text: string) => void
  // The user picked an entry of the list, whose text names its transport.
  // The text of the picked entry, after onChange gave it.
  onPick: (text: string) => void
  invalid: true | undefined
  describedBy: string | undefined
  placeholder: string
}

// The classes of the popup, the list, a group label, an entry and the empty line, from
// components/ui/combobox.tsx.
const POPUP =
  "bg-popover text-popover-foreground ring-foreground/10 data-[side=bottom]:slide-in-from-top-2 data-[side=top]:slide-in-from-bottom-2 data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0 data-closed:zoom-out-95 relative max-h-(--available-height) w-(--anchor-width) max-w-(--available-width) origin-(--transform-origin) overflow-hidden rounded-lg shadow-md ring-1 duration-100"
const LIST =
  "no-scrollbar max-h-[min(calc(--spacing(96)---spacing(9)),calc(var(--available-height)---spacing(9)))] scroll-py-1 overflow-y-auto overscroll-contain p-1 data-empty:p-0"
const LABEL = "text-muted-foreground px-2 py-1.5 text-xs"
const ITEM =
  "data-highlighted:bg-accent data-highlighted:text-accent-foreground relative flex w-full cursor-default flex-col items-start gap-0.5 rounded-md px-1.5 py-1 text-sm outline-hidden select-none"
const NOTE = "text-muted-foreground px-2 py-2 text-sm"

// The field "Server" of the DNS client: free text, with a list of known servers under it.
// The Combobox of components/ui/ takes
// no free text, so the field is built from the parts of the Autocomplete of Base UI, with the
// classes of that file. The root has no name, so no hidden input of the form holds the text. The
// list never takes in what the user typed.
export function ServerBox({ id, value, onChange, onPick, invalid, describedBy, placeholder }: ServerBoxProps) {
  const { t } = useTranslation()
  const anchor = useRef<HTMLDivElement>(null)
  // The listeners of this node, from the read of the settings page. Without them, the list has
  // the public groups alone.
  const node = useQuery({ ...settingsQuery("node"), enabled: useCan("node", "view") })
  const local = useMemo(() => (node.data === undefined ? null : localServers(node.data.settings)), [node.data])
  const groups = useMemo(() => serverGroups(local), [local])
  // The button with the arrow opens the whole list, until the user types.
  const [whole, setWhole] = useState(false)
  const wordsOf = (server: KnownServer, provider: Provider) =>
    [
      t(`dnsClient.servers.${provider}`),
      t(`dnsClient.servers.transport.${server.transport}`),
      t(`dnsClient.servers.does.${server.does}`),
    ].join(" ")
  const shown = whole ? groups : serverMatches(groups, value, wordsOf)

  return (
    <Autocomplete.Root
      items={groups}
      filteredItems={shown}
      value={value}
      itemToStringValue={(server: KnownServer) => server.server}
      onOpenChange={(open, details) => {
        if (open) setWhole(details.reason === "trigger-press")
      }}
      onValueChange={(text, details) => {
        const change = textChangeOf(details.reason)
        if (change === "keep") return
        setWhole(false)
        onChange(text)
        if (change === "pick") onPick(text)
      }}
    >
      <InputGroup ref={anchor} className="w-full">
        <Autocomplete.Input
          render={<InputGroupInput />}
          id={id}
          placeholder={placeholder}
          // The text can hold a token in the path of a DoH server, so the browser keeps no list of it.
          autoComplete="off"
          spellCheck={false}
          className="font-mono placeholder:font-sans"
          aria-invalid={invalid}
          aria-describedby={describedBy}
        />
        <InputGroupAddon align="inline-end">
          <Autocomplete.Trigger
            render={<InputGroupButton size="icon-xs" variant="ghost" aria-label={t("dnsClient.servers.open")} />}
          >
            <RiArrowDownSLine aria-hidden="true" className="text-muted-foreground size-4" />
          </Autocomplete.Trigger>
        </InputGroupAddon>
      </InputGroup>
      <Autocomplete.Portal>
        <Autocomplete.Positioner anchor={anchor} side="bottom" align="start" sideOffset={6} className="isolate z-50">
          <Autocomplete.Popup className={POPUP}>
            {/* Base UI keeps the root of Empty in the page for a screen reader, and gives it its
                children only while no entry matches. So the padding goes on the child. */}
            <Autocomplete.Empty>
              <p className={NOTE}>{t("dnsClient.servers.none")}</p>
            </Autocomplete.Empty>
            <Autocomplete.List className={LIST}>
              {(group: ServerGroup) => (
                <Autocomplete.Group key={group.provider} items={group.items} className="pb-1">
                  <Autocomplete.GroupLabel className={LABEL}>
                    {t(`dnsClient.servers.${group.provider}`)}
                  </Autocomplete.GroupLabel>
                  <Autocomplete.Collection>
                    {(server: KnownServer) => (
                      <Autocomplete.Item key={server.server} value={server} className={ITEM}>
                        <span className="font-mono break-all">{server.server}</span>
                        <span className="text-muted-foreground text-xs">
                          {t("dnsClient.servers.via", {
                            transport: t(`dnsClient.servers.transport.${server.transport}`),
                            port: server.port,
                          })}{" "}
                          {t(`dnsClient.servers.does.${server.does}`)}
                        </span>
                      </Autocomplete.Item>
                    )}
                  </Autocomplete.Collection>
                </Autocomplete.Group>
              )}
            </Autocomplete.List>
            {local?.unnamed ? <p className={NOTE}>{t("dnsClient.servers.noName")}</p> : null}
            {node.isError ? <p className={NOTE}>{t("dnsClient.servers.unread")}</p> : null}
          </Autocomplete.Popup>
        </Autocomplete.Positioner>
      </Autocomplete.Portal>
    </Autocomplete.Root>
  )
}
