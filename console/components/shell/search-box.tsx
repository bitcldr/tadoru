import { useQuery } from "@tanstack/react-query"
import { useLocation, useNavigate } from "@tanstack/react-router"
import {
  type RemixiconComponentType,
  RiArrowRightLine,
  RiArrowRightSLine,
  RiCloseLine,
  RiCornerDownLeftLine,
  RiSearchLine,
  RiSettings3Line,
} from "@remixicon/react"
import { Fragment, type MouseEvent, useCallback, useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { PAGE_ICONS } from "@/components/nav/page-icons"
import { Button } from "@/components/ui/button"
import {
  Combobox,
  ComboboxCollection,
  ComboboxEmpty,
  ComboboxGroup,
  ComboboxInput,
  ComboboxItem,
  ComboboxLabel,
  ComboboxList,
} from "@/components/ui/combobox"
import { Dialog, DialogClose, DialogContent, DialogTitle, DialogTrigger } from "@/components/ui/dialog"
import { InputGroupAddon } from "@/components/ui/input-group"
import { useSession } from "@/contexts/session"
import { zonesQuery } from "@/lib/api/zones"
import { enterKey, noneKey, type PlaceGroup, searchPlaces, zonesNote } from "@/lib/places/match"
import { isCurrentPage } from "@/lib/navigation"
import { isApple, MODAL_PARTS, opensSearch, shortcutOf } from "@/lib/places/shortcut"
import { type Place, type PlaceKind, placesFor, seesZones, zonePlaces } from "@/lib/places/table"
import type { Session } from "@/lib/session/store"
import { cn } from "@/lib/utils"

// The icon at the start of a result, by its kind: an arrow for a page or a
// tab, the gear for a setting, and the icon of the Zones page for a zone. So
// a long list shows the kind of a row after its group name scrolls away.
const KIND_ICONS = {
  page: RiArrowRightLine,
  tab: RiArrowRightLine,
  setting: RiSettings3Line,
  zone: PAGE_ICONS["/zones/"],
} as const satisfies Record<PlaceKind, RemixiconComponentType>

// The search box of the shell: the button "Search" of the top bar, the
// shortcut, and the box that finds a page, a tab, a setting or a zone. The
// box is a dialog with an inline combobox, which shows the groups of
// searchPlaces and does no filter of its own. A choice closes the box, and the move to the
// place starts once it is closed, so the focus of the box does not fight the focus of the
// page.
export function SearchBox() {
  const { t } = useTranslation()
  const session = useSession()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState("")
  // The place that the user chose, until the box is closed.
  const chosen = useRef<Place | null>(null)
  // The kind of the last choice, for the focus after the close. It stays
  // until the box opens again, because the dialog reads it after closed().
  const [choice, setChoice] = useState<PlaceKind | null>(null)
  const pathname = useLocation({ select: (location) => location.pathname })
  const apple = useMemo(() => isApple(navigator.platform), [])
  const keys = shortcutOf(apple)

  const change = useCallback((next: boolean) => {
    if (next) setChoice(null)
    setOpen(next)
  }, [])

  // The shortcut opens the box on each page of the frame, and closes it
  // again. It does not open the box over a drawer or a question.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const modal = !open && document.querySelector(MODAL_PARTS) !== null
      if (!opensSearch(event, apple, modal)) return
      event.preventDefault()
      change(!open)
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [apple, open, change])

  function choose(place: Place | null) {
    if (place === null) return
    chosen.current = place
    setChoice(place.kind)
    setOpen(false)
  }

  // The box opens empty each time. The move goes through the router, so the
  // leave guard asks as for any other move.
  function closed(isOpen: boolean) {
    if (isOpen) return
    setQuery("")
    const place = chosen.current
    chosen.current = null
    // A place of the page that shows, such as another tab, replaces the
    // entry of the history, as a click on a tab does.
    if (place !== null) void navigate({ href: place.href, replace: isCurrentPage(pathOf(place.href), pathname) })
  }

  return (
    <Dialog open={open} onOpenChange={change} onOpenChangeComplete={closed}>
      <DialogTrigger
        render={
          <Button
            variant="outline"
            size="sm"
            className="text-muted-foreground max-md:w-7 max-md:px-0"
            aria-keyshortcuts={keys.aria}
          />
        }
      >
        <RiSearchLine aria-hidden="true" />
        <span className="max-md:sr-only">{t("searchBox.button")}</span>
        <kbd
          aria-hidden="true"
          className="bg-muted pointer-events-none ml-1 hidden h-5 items-center rounded-sm px-1.5 font-sans text-xs md:inline-flex"
        >
          {t(keys.words)}
        </kbd>
      </DialogTrigger>
      <DialogContent
        showCloseButton={false}
        // After a choice of a setting, the settings form gives the focus to
        // the setting. Else the focus goes back to where it was.
        finalFocus={() => choice !== "setting"}
        // A thick gray frame around the panel, and a large soft shadow. The
        // frame is darker than the panel in the light theme and lighter in
        // the dark theme, as the frame of the page is. In the light theme, it
        // is a step darker than border, so it stands apart from the dim page.
        onMouseDown={keepFocusOnSelf}
        className="dark:bg-muted top-4 max-w-[calc(100%-2rem)] translate-y-0 gap-0 rounded-2xl bg-[color-mix(in_oklch,var(--border),var(--foreground)_8%)] p-1.5 shadow-2xl sm:top-[12vh] sm:max-w-xl"
      >
        <DialogTitle className="sr-only font-semibold">{t("searchBox.title")}</DialogTitle>
        {/* The frame has no role: its press only keeps the focus in the input. */}
        <div
          onMouseDown={keepFocusOnSelf}
          className="bg-popover ring-foreground/10 flex min-h-0 flex-col overflow-hidden rounded-xl ring-1"
          role="presentation"
        >
          <SearchPanel
            open={open}
            session={session}
            query={query}
            onQuery={setQuery}
            onChoose={choose}
            onClose={change}
          />
        </div>
      </DialogContent>
    </Dialog>
  )
}

// A press on the frame of the box or on its margins keeps the focus in the
// input, so the user can type on. A press on a part inside, such as the
// input or the close button, acts as it does.
function keepFocusOnSelf(event: MouseEvent) {
  if (event.target === event.currentTarget) event.preventDefault()
}

// A press on a part with no control, such as the footer, keeps the focus in
// the input.
function keepFocus(event: MouseEvent) {
  event.preventDefault()
}

// A key of the keyboard in the footer, as a small cap.
const KEY_CAP = "bg-background inline-flex h-5 min-w-5 items-center justify-center rounded-sm border px-1 font-sans"

type PanelProps = {
  open: boolean
  session: Session | null
  query: string
  onQuery: (query: string) => void
  onChoose: (place: Place | null) => void
  onClose: (open: boolean) => void
}

// The input and the results of the box. The dialog mounts it only while the
// box is open, so the box reads the list of zones at each open, and the
// cache drops the list when the box closes, unless the Zones page reads it
// too. While the Zones page holds the list, the box uses it with no read.
// The pages and the settings match while the list reads, and when its
// read fails.
function SearchPanel({ open, session, query, onQuery, onChoose, onClose }: PanelProps) {
  const { t } = useTranslation()
  // A list in the cache, such as the one of the Zones page, serves as it is.
  const read = useQuery({
    ...zonesQuery(),
    enabled: seesZones(session),
    refetchOnMount: (query) => query.state.data === undefined,
  })
  const places = useMemo(() => placesFor(session, t), [session, t])
  const zones = useMemo(() => zonePlaces(read.data?.data ?? [], session, t), [read.data, session, t])
  const all = useMemo(() => [...places, ...zones], [places, zones])
  const groups = useMemo(() => searchPlaces(all, query), [all, query])
  const note = zonesNote({ loading: read.isLoading, failed: read.isError && read.data === undefined }, query)
  const none = noneKey(note)
  // The result with the highlight, for the words of the footer.
  const [active, setActive] = useState<Place | null>(null)
  return (
    <Combobox
      inline
      open={open}
      onOpenChange={(next) => {
        if (!next) onClose(false)
      }}
      items={groups}
      filter={null}
      autoHighlight
      inputValue={query}
      onInputValueChange={onQuery}
      value={null}
      onValueChange={onChoose}
      onItemHighlighted={(place: Place | undefined) => setActive(place ?? null)}
      itemToStringLabel={(place: Place) => place.label}
      isItemEqualToValue={(a: Place, b: Place) => a.id === b.id}
    >
      <ComboboxInput
        showTrigger={false}
        placeholder={t("searchBox.placeholder")}
        aria-label={t("searchBox.title")}
        // The input has a field of its own, in light gray. It has the focus
        // while the box is open, so its border stays light, with no ring.
        className="bg-muted/60 has-[[data-slot=input-group-control]:focus-visible]:border-input m-2 mb-1 h-10 rounded-lg has-[[data-slot=input-group-control]:focus-visible]:ring-0"
      >
        <InputGroupAddon align="inline-start" className="pl-3">
          <RiSearchLine aria-hidden="true" />
        </InputGroupAddon>
        <InputGroupAddon align="inline-end">
          <DialogClose render={<Button variant="ghost" size="icon-sm" />}>
            <RiCloseLine aria-hidden="true" />
            <span className="sr-only">{t("searchBox.close")}</span>
          </DialogClose>
        </InputGroupAddon>
      </ComboboxInput>
      <ComboboxEmpty onMouseDown={keepFocus} className="text-muted-foreground flex px-4 py-6 text-sm empty:p-0">
        {none === null ? null : t(none, { query: query.trim() })}
      </ComboboxEmpty>
      {/* A press on a group name or on the padding keeps the focus in
          the input, so the user can type on. */}
      <ComboboxList className="max-h-[min(24rem,60dvh)] scroll-py-2 px-2 py-1" onMouseDown={keepFocus}>
        {(group: PlaceGroup) => (
          <ComboboxGroup key={group.value} items={group.items} className="not-last:mb-2">
            <ComboboxLabel className="px-3 pt-2 pb-1">{t(`searchBox.${group.value}`)}</ComboboxLabel>
            <ComboboxCollection>{(place: Place) => <Result key={place.id} place={place} />}</ComboboxCollection>
          </ComboboxGroup>
        )}
      </ComboboxList>
      {/* The press only keeps the focus in the input, so it is no action of its own. */}
      {/* eslint-disable-next-line jsx-a11y/no-noninteractive-element-interactions */}
      <p
        role="status"
        onMouseDown={keepFocus}
        className={cn(
          "border-t px-4 py-2 text-sm empty:hidden",
          note === "failed" ? "text-crimson" : "text-muted-foreground",
        )}
      >
        {note === "reading" ? t("searchBox.zonesReading") : note === "failed" ? t("searchBox.zonesFailed") : null}
      </p>
      {/* The footer says what Enter does for the result with the highlight,
          and that Escape closes the box. It stays while the list has
          results, so the box keeps its height when the pointer leaves the
          list and takes the highlight. It repeats what the keys of the list
          do, so a screen reader skips it, as it skips the keys on the button. */}
      {groups.length === 0 ? null : (
        <div
          aria-hidden="true"
          onMouseDown={keepFocus}
          className="bg-muted/50 text-muted-foreground flex h-9 shrink-0 items-center gap-2 border-t px-4 text-xs"
        >
          {active === null ? null : (
            <>
              <kbd className={KEY_CAP}>
                <RiCornerDownLeftLine className="size-3" />
              </kbd>
              <span>{t(enterKey(active.kind))}</span>
            </>
          )}
          <kbd className={cn(KEY_CAP, "ml-auto")}>{t("searchBox.escape")}</kbd>
          <span>{t("searchBox.escapeHint")}</span>
        </div>
      )}
    </Combobox>
  )
}

// One result: the icon of its kind, its label, the key of a setting in the
// mono face, and the trail of the places above it in small gray type. The
// key hides on a narrow screen, where the trail says where the setting is.
// The result with the highlight gets a thin border on its gray.
function Result({ place }: { place: Place }) {
  const { t } = useTranslation()
  const Icon = KIND_ICONS[place.kind]
  return (
    <ComboboxItem
      value={place}
      className="data-highlighted:border-border items-start gap-3 rounded-lg border border-transparent px-3 py-2.5"
    >
      <Icon aria-hidden="true" className="text-muted-foreground mt-0.5" />
      <span className="flex min-w-0 flex-1 flex-col gap-0.5">
        <span className="flex items-baseline justify-between gap-3">
          <span className={cn("min-w-0", place.kind === "zone" && "font-mono break-all")}>{place.label}</span>
          {place.key === "" ? null : (
            <span className="text-muted-foreground hidden shrink-0 font-mono text-xs sm:inline">{place.key}</span>
          )}
        </span>
        <span className="text-muted-foreground flex flex-wrap items-center gap-x-0.5 text-xs">
          {place.trail.map((part, index) => (
            <Fragment key={index}>
              {/* A screen reader hears the parts with a comma between them. */}
              <span className="sr-only">{t("searchBox.trailSeparator")}</span>
              {index > 0 ? <RiArrowRightSLine aria-hidden="true" className="size-3" /> : null}
              <span>{part}</span>
            </Fragment>
          ))}
        </span>
      </span>
    </ComboboxItem>
  )
}

// The path of an address, without its query string.
function pathOf(href: string): string {
  return href.split("?")[0] ?? href
}
