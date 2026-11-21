# Design System

Design for the question the user came with first, and for looks second. Read this page before you
change a page, a form, a table, a dialog or a color. The tokens live in `app/globals.css`.

## The idea

辿る (tadoru) means to follow a path, step by step. Recursive resolution is such a path: the root,
the top-level domain, the authoritative server, the answer. The one bold element of the console is
that path. Where the console shows one answer in detail, it draws the chain as a horizontal line of
stops: the device, the policy that applied, the cache or each server asked, and the answer. A
blocked query stops at the rule that blocked it. Every other surface stays quiet.

## Color

The console uses the neutral theme of shadcn: white, black and grays, in light and dark. The
maintainer chose it on 2026-10-18, in place of the indigo theme of the first draft. The shadcn
tokens (`background`, `foreground`, `primary`, `muted`, `accent`, `border`, `sidebar` and the
others) keep their shadcn values, with one exception. The light `muted-foreground` is `#707070`,
darker than the `oklch(0.556 0 0)` of shadcn (about `#737373`), because that gray gives text
4.34:1 on `muted`, below the quality floor. The dark `muted-foreground` keeps its shadcn value.
Three state colors carry meaning only.

| Token     | Light     | Dark      | Use                       |
| --------- | --------- | --------- | ------------------------- |
| `pine`    | `#2E7A57` | `#6FC29A` | Answered, secure, healthy |
| `ochre`   | `#976100` | `#E0B055` | Stale, waiting, degraded  |
| `crimson` | `#B0263B` | `#F07A8A` | Blocked, failed, refused  |

A state color marks its state and nothing else. It is never decoration. A state also has a word or
an icon, because a color alone fails a reader who cannot see it. Surfaces step from the background
by lightness, not by a new hue.

The error state of the console uses `crimson`. The shadcn token `destructive` stays only inside the
shadcn parts: a field with an error, and the button of an action that removes. The console does
not edit those parts, so `destructive` keeps its shadcn value.

The parts of the chart of queries have four tokens of their own (ADR-018). The normal mass is two
steps of gray, and the parts that went wrong are two steps of crimson. The donut "How answered" of
an older server has the same four parts. The one series of the chart "Active devices per hour" has a gray of its own (ADR-057),
and an hour that was not counted has a band in `muted`.

| Token             | Light              | Dark               | Use                    |
| ----------------- | ------------------ | ------------------ | ---------------------- |
| `series-cached`   | `muted-foreground` | `muted-foreground` | Answered from cache    |
| `series-answered` | `#b0b0b0`          | `#5e5e5e`          | Answered from a source |
| `series-blocked`  | `#d9707f`          | `#fbc6cc`          | Blocked                |
| `series-failed`   | `crimson`          | `crimson`          | Failed                 |
| `series-devices`  | `#525252`          | `#d4d4d4`          | Devices (ADR-057)      |

The donuts use a neutral gray ramp for categories (ADR-060). Record types, response codes and
transports each keep one order on the ring, with the tokens below. Each theme has its own ramp.

| Token            | Light     | Dark      |
| ---------------- | --------- | --------- |
| `category-1`     | `#333333` | `#eeeeee` |
| `category-2`     | `#606060` | `#c5c5c5` |
| `category-3`     | `#858585` | `#9a9a9a` |
| `category-4`     | `#adadad` | `#737373` |
| `category-5`     | `#c8c8c8` | `#505050` |
| `category-6`     | `#d3d3d3` | `#434343` |
| `category-other` | `#dedede` | `#353535` |

The donut "How answered" keeps its six sources (ADR-059). Cached and Blocked keep the chart
colors, `series-cached` and `series-blocked`. Authoritative, Written by this server, Forwarded and
Resolved take `category-1`, `category-2`, `category-5` and `category-4`.
Only the transports take `category-6`, for DoQ, because DoH3 gives them a sixth part besides
Other (ADR-078).
The legends, numbers, tips and separators identify the parts when gray shades are close.
Crimson keeps its meaning for blocked or failed queries. The chart of queries keeps its existing colors.

Each chart also has a legend with words, so a part of a chart is never named by its color alone.

The token `brand` (`#E0452B`, the same in both themes) is the red dot of the Tadoru mark. Nothing
else uses it.

## Type

Atkinson Hyperlegible Next for the interface. Atkinson Hyperlegible Mono for domain names, IP
addresses, record data and TOML. In a domain name, `l`, `1` and `I` must never look alike, and
neither must `0` and `O`. This family was drawn for that. The fonts are files in the build.

- Body text is 15 to 16 px. Lines stay under 80 characters.
- Every number uses tabular figures, so columns line up.
- One weight for headings (600) and one for body text (400). The code of the console never
  uses 500, and emphasis gets no third weight: a color or a label marks it.
- The parts that `components/ui/` draws keep the weight that shadcn ships: 500 for a button, a
  field label and its legend, a tab, a menu label and a sidebar label. The console sets no
  weight on such a part. The one exception is the title of a dialog, a sheet, a drawer or a
  popover, which is a heading at 600. The maintainer chose this on 2026-11-04.
- A heading at 600 is also the title of an empty state, such as a page with no items or a zone
  that is gone, and the title of a problem while its detail shows under it. A problem with no
  detail is one line of body text. Outside the parts of shadcn, a column header, a status line,
  a line in a box and a name in a table are body text at 400.
- The title of a card of numbers, such as "Query activity" on the overview, is a heading at 600.
  The label of each number in it, such as "Queries", is small gray text at 400, not a heading.
  The maintainer chose this on 2026-11-04 (decision 145).

## Layout

- The frame is the inset sidebar of shadcn, as in its dashboard block. The maintainer chose it on
  2026-11-01. On a wide screen, the sidebar sits on the `sidebar` gray, and the page sits beside
  it in a panel of `background`, with a margin of 0.5rem, the `xl` radius and a small shadow. The
  panel differs from the frame by lightness only, as the rule of color asks: it is lighter than
  the frame in the light theme, and darker in the dark theme. The sidebar is 16rem wide, and it folds to a rail of icons, 3rem wide (ADR-068). On
  a narrow screen, the panel fills the screen with no margin, and the sidebar opens as a sheet.
- The sidebar: the mark and the name at the top, the groups and their pages with an icon each,
  the current page on the `sidebar-accent` gray, the link to the help at the bottom of the list,
  and the user menu in the footer. The version of the server is the last line of the footer,
  under the user menu. It is gray type at weight 400, smaller than the items of the sidebar:
  `text-xs` where the items are `text-sm` (ADR-061). The folded rail shows the mark, the icon of
  each page with its name in a tooltip, the icon of the help and the first letter of the user. It
  hides the group labels and the version (ADR-068).
- A top bar at the top of the panel, 3rem high, with a line under it: the button of the sidebar,
  the breadcrumb, the node selector, the button "Search" and the blocking switch (ADR-012,
  ADR-064).
- Content is left-aligned. Tables are the main surface. A row is 36 to 40 px high.
- The overview opens with its title and one status icon of the health beside it, then cards of
  numbers (ADR-014, ADR-056). The popup of the icon names each problem. The cards differ by
  content. They do not share one shadow, and they carry no gradient.
- A form is one column. Each field shows its name, its help text and its error, in that order.
  A settings form puts the label and the input of each setting side by side from 56rem
  (ADR-025). The DNS client form puts two fields in each row from 56rem of the form, read across:
  Name and Server, then Transport and Type with Ask at the end (ADR-083). Its Options stand in
  groups with a heading each, a `FieldSet` with its `FieldLegend`, and each cell of the same two
  columns is one whole group, with no border and no indent (ADR-086). A form that puts fields side by side uses `ColumnLayout` of
  `components/forms/column-layout.tsx`, and only where an ADR names the form. It goes inside an
  element with `@container`, such as the form, or inside a `FieldGroup`. Its columns are equal
  and share the full width of the form, two from 56rem, three from 72rem and four from 80rem,
  each field fills its column, and narrower it is one column (ADR-085). The short help stays
  under the input.
- A switch with a label beside it sits on the first line of the label, in the middle of a box as
  high as that line, and its short help starts under the label, not under the switch (ADR-086).
  `SwitchField` of `components/forms/switch-field.tsx` draws such a switch, and the DNS client
  draws its own, with an info button. A list of switches puts them first in their group, so they
  share one edge.
- A field that an on/off choice controls, a switch or a choice of two such as block or allow,
  stands under that choice and is grayed out in place (disabled) where that choice makes the server
  drop or refuse it, so no field moves. Its description names the help of the choice, which says
  why. It stands on the same edge as the choice, with no indent (ADR-087). Examples are DO and
  "Payload size" without "Send EDNS" of the DNS client, and "Its allow rules cancel" of a list and
  "Answer" of a pattern for an allow list or rule. A field that the server keeps and that applies
  again when the choice turns back stays enabled: the lists and names of a group of devices stay
  enabled while its "Block for this group" is off. A field that belongs to one value of a choice
  among several shows only while that value is picked, such as the addresses of the answer "The
  addresses below" of a pattern, and the lists of "Only these lists" of a group (decision 841, task
  8i of `docs/07-parity/04-tools.md`).
- A choice from a closed list is a Combobox with its search box in the list, `ChoiceBox` of
  `components/forms/choice-box.tsx`, never a native select (ADR-076). The list follows the theme,
  and the choice in its button is the text of a field, at 400.
- A field of free text with suggestions, such as "Server" of the DNS client, is an `Autocomplete`
  of Base UI in the look of `ChoiceBox` (ADR-081). The user can pick a suggestion or type any text.
- A form that adds or edits one item opens in a drawer (ADR-049). On a wide screen, the drawer
  slides in from the right, beside the table, over a light dim with no blur. On a phone, it rises
  from the bottom. Its title and its buttons stay in place, and only the fields scroll. The review
  before a save takes the place of the form in the same drawer. A review that opens from a save
  bar, not from a form, closes to the page on "Back", and keeps the draft. To close a form with
  changes, the first Cancel turns into "Discard changes", in the destructive style, with a line
  that says what a second click does. In a form whose own action is destructive, such as "Replace
  records", the armed Cancel keeps the outline and only its text turns red, so the footer does not
  show two red actions. There is no dialog for it. A view that shows what the server shows only
  once, such as a new token, says "Close" in place of Cancel, and asks before it closes. Its armed
  button and line say what the close loses, such as "Close without copying", not "Discard
  changes". A question before an action, such as "Remove this record?", stays a small dialog in the
  middle.
- The manual says "panel" for a drawer. It keeps the word "dialog" for a question, such as
  "Thaw", and never calls a form or a review a dialog.
- A form that opens from another panel, such as "Allow this name" from the path of an answer,
  shows alone. The panel hides while the form is on screen, so one drawer never lies over
  another, and the form has the width of any form. When the form is gone, whatever closed it, the
  panel shows again where it was, and the focus goes back to the button that opened the form. The
  maintainer chose this on 2026-11-02.
- A settings form is an exception (ADR-025, ADR-067). When the form is 56rem wide or more, each
  setting is a row of two columns. The name, a short text of one sentence, the limits and the
  error are on the left, at most about 60 characters wide. The input is on the right and fills
  the rest of the row. Beside a tall input, the name stays at the top. A thin line separates two
  rows. Under 56rem, the setting is one column.
- The whole help of a setting, with its context and its example, opens from an info button beside
  the name: the icon `RiInformationLine` at 16 px in `muted-foreground`, in a ghost button of
  24 px. The button is not part of the label, so a click on the name still focuses the input.

## Motion

Motion answers what the user did: a menu opens, a row expands, a change is saved. Pages do not
animate in. Every animation stops under `prefers-reduced-motion`.

Two motions answer the poll and not the user, and the maintainer chose both on 2026-11-21
(`docs/02-monitor/01-polling.md`). The ring of "Read now" drains over the time to the next read.
The digits of a figure that a poll changes roll to their new digits in 240 ms, and the other
digits stay still. Neither one runs under `prefers-reduced-motion`.

## Words

- Sentence case everywhere. No labels in capital letters, and no small label above every heading.
  A label of a value, as the rule below asks, is not such a label.
- Name things as the user knows them: "Blocklists", not "blocking sources".
- A button says what it does: "Save changes", "Refresh list", "Turn blocking off for 10 minutes".
  The toast uses the same verb: "Changes saved".
- An error says what happened and what to do. It does not apologize.
- An empty page says what goes there, and offers the action that adds it.
- A question before a destructive action names what it removes.
- Every value on a page has a label or a heading that says what it is. A bare line of values,
  such as a name, a type and a time side by side, is not enough.
- A record that shows as a line of a zone file, such as `www 300 IN A 192.0.2.1`, labels each
  part: "Name", "TTL" with its tip, "Type" with the tip of the type, and "Data" for the whole
  data. A part that the line does not have has no label. A heading over a list of such lines, such
  as "New records", does not replace the labels. The maintainer chose this on 2026-11-04, in place
  of one value under its heading.
- A code or a short word, such as a response code, a record type or a source, has a plain
  description beside it, or in a tooltip that touch and keyboard can open: "NXDOMAIN, the name
  does not exist". The maintainer
  asked for this on 2026-11-01, so that each page tells the user more.
- A popup of help text, such as the help of a setting or of a row of a donut legend, is 24rem
  wide (`w-96`) and never wider than the screen (`max-w-(--available-width)`). Its text is
  `text-sm`, and its title, where it has one, is the name that it explains, at 600. A tap, a
  click, Enter or Space on its trigger opens it. A pointer that rests on the trigger opens
  nothing. Escape closes it and gives the focus back to the trigger. A popup taller than the
  screen scrolls inside. On a phone, the help of a setting opens above its button, so it does not
  cover the input.
- A short gloss of a code, such as "TTL" in `CodeTip`, is different: a small popup at most 20rem
  wide (`max-w-xs`), which a pointer that rests on the code opens too.

## What to avoid

These are the marks of a generated design:

- A cream background with a terracotta accent, or a near-black background with an acid-green
  accent.
- Identical rounded cards with one shadow, and gradients as decoration.
- Strings joined with middle dots, a `→` after link text, and numbered markers on content that is
  not a sequence.
- An entrance animation on every section.

## The quality floor

- Every page works at 360 px wide.
- Every control has a visible keyboard focus.
- Text meets WCAG 2.1 AA contrast in both themes: 4.5:1 for body text. `tests/app/contrast.test.ts`
  computes the ratio of each state color and of `muted-foreground` on each surface and tint of
  `app/globals.css`, so a change of a color that drops text below the floor fails the test.
- Every page has a loading state, an empty state and an error state.
