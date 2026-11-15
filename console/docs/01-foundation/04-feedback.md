# Feedback

## What

The feedback helpers tell the user what happened. They are the toasts, the message of a problem,
the question before an action, and the loading, empty and error states of a page.

## Why

Without one set of helpers, each page says success and failure in its own words. A user then
cannot learn where to look, and a page can hide the words of the server behind a message of its
own.

## Routes

The helpers call no route. They show the `Problem` that `02-api-client.md` gives.

## Design

### The message of a problem

`problemMessage(problem, t)` in `lib/feedback/problem-message.ts` turns a `Problem` into words.
It takes the i18next function `t` as a parameter, so a test passes a stub, and Node never loads
the JSON files of i18next.

- If the problem has a `title`, the message is the `title` and the `detail` as they are. The
  console does not invent a message where the server gave one.
- If the problem has no `title`, the message is the text for its HTTP status.
- If the type is `about:blank`, the `title` is only the status text of HTTP. The message is then
  the text for its HTTP status too. A body that was not a problem document gets this type.
- In both cases, the message keeps the `detail` of the server.
- The console makes four problems of its own: `console/network`, `console/bad-body`,
  `console/unknown-role` and `console/superseded`. Each one has its own text, and keeps its
  `detail`. The helper looks the type up in a `Map`, so a type such as `toString` from the server
  is not taken for one of them.
- The helper gives `{ title, detail? }`, so a toast or a state can show the two parts apart.

### The toasts

`lib/feedback/toast.ts` has three toasts over Sonner:

- `saved(message)`: the change worked. It uses the verb of the button, such as "Changes saved".
- `failed(problem, t)`: the change failed. It shows `problemMessage`.
- `info(message)`: a fact that needs no action.

### The question before an action

`components/feedback/ask.tsx` wraps the shadcn `alert-dialog`. The question names what the
action removes, such as "Flush 4 120 entries from the cache?". The button says what it does.
The question opens with the focus on Cancel. The action button has the destructive style.

### The form drawer

`components/forms/form-drawer.tsx` holds a form that adds or edits one item (ADR-049). It slides
in from the right on a screen of 768 px and wider, and rises from the bottom on a phone, above
its keyboard. The title and the footer stay, and only the fields scroll. The form puts its
`FormDrawerBody` and its `FormDrawerFooter` in one `<form>`, with `FormDrawerCancel` in the
footer, and tells the footer whether it holds a change (`edited`), whether it sends (`sending`),
and whether its own action is destructive (`destructive`).

Each open starts a new form: the drawer keys its form by a count of the opens, so an open while
the drawer slides out does not show what the user typed before. On a wide screen, the first field
takes the focus as the drawer opens. An input out of the tab order, such as the hidden input of a
zone file, does not count, so a form with no field gives the focus to its first control. On a
phone, the drawer itself takes the focus.

A form with no change closes at once. With a change, the first click on Cancel arms it: the
button says `feedback.discardChanges` in the destructive style, and the footer shows the line
`feedback.discardAgain` in a polite live region. The second click discards and closes. Escape, a
click outside, the close button and a swipe arm the same button and move the focus to it, so a
second Escape or a click discards. The button says "Cancel" again when the focus moves to another
control, and when the view changes, such as from a review back to its form (ADR-052). A browser
that does not focus a clicked button, such as Safari and Firefox on macOS, gives no blur on a click
of "Back", so the Cancel that goes ends the arm. A form with two views gives each view its own key,
so each change of view mounts a new Cancel. Arming drops an action that the form waits to run (`onCloseAsked`). In a form whose own
action is destructive, such as "Replace records", the armed button keeps the outline and only its
text turns red (`cancelLook`), so the footer does not show two red actions.

While the form sends, or reads a file before it sends, nothing closes the drawer: Cancel is off,
and Escape, a click outside, the close button and a swipe do nothing (the step `hold`). A close by
code still closes, so a saved outcome closes the drawer. The back gesture of a phone cannot be
held, so it closes the drawer also during a send. The request still runs to its outcome, and a
saved change still shows its toast. The page then keeps no pending key for it
(`pendingAfterSend` of `features/zones/add.ts` for the zones), so the text of a file does not
stay in memory.

A view that shows second in the drawer, such as a picker over the form that it fills, gives
`onBack` to `FormDrawerFooter` (ADR-070.3). There, Cancel says "Back" (`word="back"`). Cancel,
Escape, a click outside, the close button and a swipe run `onBack` and hold the drawer, with or
without a change (the step `back`). Where the back loses what the user typed in the view, the view
also gives `backLoses`. Then the first close of an edited view arms the button, and the second
goes back. It never discards and closes. Such a view gives its own `armed` words, such as "Discard
and go back", and the type of the props refuses `backLoses` without them. A close by code still
closes, and the back gesture of a phone closes the drawer at once. `closeStep`, `cancelStep`,
`backOf`, `holds`, `closeAction`, `cancelLook`, `cancelWord`, `armedLine`, `afterBlur`,
`afterGone`, `nextShown`, `takesDone`, `reviewFooter` and `inputsEdited` in `lib/form-close.ts`
hold the rules.

A review before a save shows in the same drawer, with "Back" (`feedback.back`) in place of Cancel
(`FormDrawerCancel word="back"`, `cancelWord`). The review of the records of a zone, the review of the
lists of the Blocklists page and of the Rules page (`ListsReview` of
`components/forms/list-parts.tsx`), and the review of a settings form (`Review` of
`features/settings/review.tsx`) open from the save bar. So their "Back" closes the drawer and
keeps the draft on the page. A review holds no change, so it closes at once. While the save sends,
nothing closes it (`reviewFooter`), and the page ignores a close. The back gesture of a phone
cannot be held, but the page keeps the review open until the save answers. A page can pass `finalFocus` to the drawer,
such as the review of the lists, which gives the focus to the row that a refusal of the check
names.

A view that shows what the server made, such as a new token, says "Close" (`feedback.close`,
`FormDrawerCancel word="close"`) in place of Cancel, because nothing is left to cancel. The token
shows once, so the view counts as a change: a close arms the button, as in a form with a change.
A close there does not drop a change, so the view gives its own armed words to the footer
(`armed` of `FormDrawerFooter`, `ArmedWords`): "Close without copying" and its line, in place of
`feedback.discardChanges` and `feedback.discardAgain`. `cancelWord` and `armedLine` give the keys.
Once "Copy" worked, the view holds no change, and "Close" closes at once (ADR-054).

A form that opens from a panel, such as the name form from the path of an answer, shows alone.
The panel hides for as long as the form is on screen, and the form is as wide as any other form.
The drawer does not know the panel: its page passes `onClosed`, which runs when the drawer has
slid out, whatever closed it (Cancel, Discard changes, Escape, a click outside, the close button,
a swipe, the back gesture, or a saved add). The panel then shows again as it was, with its scroll,
and the focus goes back to the button that opened the form. What shows when is
`pathView` and `slidOutStep` of `features/query-log/path-view.ts`. The maintainer chose this on 2026-11-02, in
place of a narrower drawer over a dimmed strip of the panel.

"Done" or the action of a form runs only while its drawer is open (`takesDone`). While the drawer
slides out, its popup still takes a click, and that click adds nothing and sends nothing.

### A file and a download

`FileField` of `components/forms/file-field.tsx` is the field of a text file that a form sends,
such as a zone file. It is a button, "Choose a file", that opens a hidden file input, and a line
with the name and the size of the chosen file. The form gives the label, the help, the bound of the
server and the error. The error is a line with `role="alert"`, and the focus moves to the button.
`fileText`, `fileTooLarge`, `fileSize` and `fileValues` of `lib/file-text.ts` hold its rules.
`downloadText(text, fileName)` of `lib/download.ts` saves a text that the server gave as a file,
through a `Blob` and an object URL. The zones use both, and the blocking lists will too
(ADR-048.3).

### A choice from a list

A field that picks one word of a closed list is `ChoiceBox` of `components/forms/choice-box.tsx`,
the shadcn Combobox with its search box in the list (ADR-076). It takes the place of every native
select. The caller gives the value, the choices with their words, and a placeholder for a value
that no choice holds. A choice that is a name, a key or a record type takes the monospace font.
The button shows the choice, as wide as the longest one. A click, Enter, Space or an arrow key
opens the list, and its search box takes the focus. A text narrows the list and marks its first
choice for Enter. A letter on the closed button picks the next choice that starts with it, as a
select does. A click on the label of the field opens the list too. The list is as wide as the
button, at least 12rem, and never wider than the screen. The list and its search box take the
name of the field as the list opens, from the aria-label of the button or the words of its labels,
so a screen reader says "Search Log level", not "Search" alone.

### The states

`components/feedback/states.tsx` has three states for a page or a panel:

- Loading: the shadcn `skeleton` in the shape of the content.
- Empty: what goes there, and the action that adds it.
- Error: what happened and what to do, from `problemMessage`, with a button that tries again.

### Words on the screen

| Key                       | Text                                                                         |
| ------------------------- | ---------------------------------------------------------------------------- |
| `feedback.cancel`         | Cancel                                                                       |
| `feedback.back`           | Back                                                                         |
| `feedback.tryAgain`       | Try again                                                                    |
| `feedback.loading`        | Loading                                                                      |
| `feedback.close`          | Close                                                                        |
| `feedback.discardChanges` | Discard changes                                                              |
| `feedback.discardAgain`   | Click again to close without your changes.                                   |
| `forms.file.choose`       | Choose a file                                                                |
| `forms.file.chosen`       | {{file}}, {{size}}                                                           |
| `forms.choice.search`     | Search                                                                       |
| `forms.choice.searchOf`   | Search {{name}}                                                              |
| `forms.choice.none`       | No choice matches.                                                           |
| `problem.status.400`      | The server cannot read this request.                                         |
| `problem.status.401`      | Your session ended. Log in again.                                            |
| `problem.status.403`      | Your role cannot do this.                                                    |
| `problem.status.404`      | The server cannot find this.                                                 |
| `problem.status.409`      | Another change came first. Read the page again.                              |
| `problem.status.429`      | Too many attempts. Wait, then try again.                                     |
| `problem.status.500`      | The server failed. Try again later.                                          |
| `problem.status.503`      | The server is busy. Try again soon.                                          |
| `problem.status.other`    | The server answered with status {{status}}.                                  |
| `problem.network`         | The console cannot reach the server.                                         |
| `problem.badBody`         | The server sent an answer that the console cannot read.                      |
| `problem.superseded`      | A newer request replaced this one.                                           |
| `problem.unknownRole`     | The server named a role that this console does not know. Update the console. |

## Tasks

- [x] Add the shadcn `alert-dialog` and `skeleton` primitives with the shadcn CLI.
- [x] Write `problemMessage`.
- [x] Write the `saved`, `failed` and `info` toasts over Sonner.
- [x] Write the question before an action.
- [x] Write the loading, empty and error states.
- [x] Add the strings to `i18n/locales/en/common.json`.

## Testing

- `tests/lib/feedback/problem-message.test.ts`, with a stub `t`: a problem gives its `title` and
  `detail` as they are. A problem without a title gives the message for its status. A problem of
  the type `about:blank` gives the message for its status and keeps the `detail`.
- By hand: each toast, the question and each state, at 360 px and wide, in both themes, and with
  the keyboard only. The question opens with the focus on Cancel.
