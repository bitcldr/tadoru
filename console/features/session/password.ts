// The rules of the password field of the login and setup forms.

// The part of a key event that the rule reads. Chrome sends a keydown with no
// getModifierState when it fills in a saved password, so the method is
// optional.
export type KeyState = { getModifierState?: (key: string) => boolean }

// Whether Caps Lock is on after a key event of the password field. The field
// reads it on each keydown and keyup, because a browser can give the new state
// of the Caps Lock key only on one of the two. An event that cannot tell gives
// false, so the form never shows the warning without a cause.
export function capsLockOn(event: KeyState): boolean {
  return typeof event.getModifierState === "function" && event.getModifierState("CapsLock")
}

// What the password field and its toggle show. The input type follows the
// toggle. The name of the toggle says what a click does: while the password is
// hidden, the toggle offers to show it, and while it shows, to hide it.
export type PasswordView = { type: "password" | "text"; label: "login.showPassword" | "login.hidePassword" }

export function passwordView(shown: boolean): PasswordView {
  return shown ? { type: "text", label: "login.hidePassword" } : { type: "password", label: "login.showPassword" }
}

// The part of a field of the form that the rules below read.
export type PasswordSpec<Name extends string> = {
  name: Name
  type?: "text" | "password" | "code"
  // A text that is a secret too, such as the setup token. A refusal keeps it, and a page that hides does not.
  secret?: boolean
}

// The names of the fields of a form that hold a password or a code, from its
// spec. The spec says what a field is, so a password that shows as text still
// counts.
export function passwordNames<Name extends string>(fields: readonly PasswordSpec<Name>[]): Name[] {
  return fields.filter((field) => field.type === "password" || field.type === "code").map((field) => field.name)
}

// The inputs of a form by name, as form.elements gives them.
export type NamedInputs = { namedItem: (name: string) => unknown }

// After a refusal, the form clears each password and code and keeps the rest,
// also the field `keeps`, such as a code with a letter too few.
// It finds them by the names of the spec, not by the type of the input. Each
// send hides the password before the answer comes, so a search by type would
// find them too. The names are a second guard that does not hang on that
// order.
export function clearPasswords<Name extends string>(
  fields: readonly PasswordSpec<Name>[],
  inputs: NamedInputs,
  keeps?: Name,
): void {
  for (const name of passwordNames(fields)) if (name !== keeps) empty(inputs, name)
}

// When the page hides, the form clears each password, each code and each other secret.
export function clearSecrets<Name extends string>(fields: readonly PasswordSpec<Name>[], inputs: NamedInputs): void {
  for (const name of passwordNames(fields)) empty(inputs, name)
  for (const field of fields) if (field.secret) empty(inputs, field.name)
}

function empty(inputs: NamedInputs, name: string): void {
  const input = inputs.namedItem(name)
  if (typeof input === "object" && input !== null && "value" in input) input.value = ""
}

// What changes the password field that shows its password: a click on the
// toggle of a field, or a send of the form.
export type ShownEvent<Name extends string> = { kind: "toggle"; name: Name } | { kind: "send" }

// The password field that shows its password after the event, or null. A
// click on a toggle shows the password of its field, or hides it when it
// shows. Each send hides the password, so the form never sends and waits with
// a password on the screen.
export function shownAfter<Name extends string>(shown: Name | null, event: ShownEvent<Name>): Name | null {
  if (event.kind === "send") return null
  return shown === event.name ? null : event.name
}
