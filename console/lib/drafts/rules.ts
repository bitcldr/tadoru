// The rules of each setting, from the OpenAPI document of the server.
// A property of the body schema, ServerPatch or NodePatch, gives
// the limits, the closed words and x-restart. A property of the read
// schema, Server or Node, gives the default. A setting of [zones] goes by
// its dotted name in the body, and its default is in the schema that the
// zones property of Server refers to. A server with no rules in its schema
// gives empty rules, and the form then shows no line of limits.

import type { OpenApiDocument } from "../api/openapi.ts"
import type { Field, SettingsFile } from "./fields.ts"

export type Rules = {
  // The limits of the value: of a number for a whole field, of the count of
  // entries for a list, and of the count of characters for a text field.
  least?: number
  most?: number
  // The value that runs when the file leaves the key out, for the line of
  // limits: a number or a text.
  fallback?: number | string
  // The same default as the server gives it, of any type, such as a list or
  // a switch. Absent where the setting has no default.
  initial?: unknown
  // The length of a text counts bytes of UTF-8, not characters: the schema
  // gives x-max-bytes, such as outbound_proxy_user, and `most` is that count.
  bytes?: true
  // The closed words of a choice, or of each entry of a set (items.enum of
  // an array), in the order of the server.
  choices?: readonly string[]
  // Some changes of the setting wait for the next start of the server.
  restart: boolean
}

export type RuleBook = ReadonlyMap<string, Rules>

export const NO_RULES: RuleBook = new Map()

const SCHEMAS: Record<SettingsFile, { body: string; read: string }> = {
  server: { body: "ServerPatch", read: "Server" },
  node: { body: "NodePatch", read: "Node" },
  blocking: { body: "BlockingPatch", read: "Blocking" },
  signIn: { body: "SignInPatch", read: "SignIn" },
}

type Property = Record<string, unknown>

// The rules of each setting of one file, by its name in the body of a PATCH.
export function rulesOf(spec: OpenApiDocument, file: SettingsFile): RuleBook {
  const { body, read } = SCHEMAS[file]
  const properties = propertiesOf(spec, body)
  const book = new Map<string, Rules>()
  for (const [key, value] of Object.entries(properties)) {
    if (!isObject(value)) continue
    book.set(key, rulesOfProperty(value, readProperty(spec, read, key)))
  }
  return book
}

// The field with the rules of its setting. A choice with no closed words
// becomes a text field, and a set with none a list, one word on each line, so
// the user can still type a value: with an older server, and when the
// OpenAPI document did not load.
export function withRules(field: Field, book: RuleBook): Field {
  const rules = book.get(field.key)
  const ruled: Field = rules === undefined ? field : { ...field, ...rules, ruled: true }
  if (rules?.choices !== undefined) return ruled
  if (field.kind === "choice") return { ...ruled, kind: "text" }
  if (field.kind === "set") return { ...ruled, kind: "list" }
  return ruled
}

function rulesOfProperty(property: Property, read: Property): Rules {
  const rules: Rules = { restart: property["x-restart"] === true }
  const [low, high] = limitKeys(property)
  const least = property[low]
  const most = property[high]
  if (typeof least === "number") rules.least = least
  if (typeof most === "number") rules.most = most
  const bytes = property["x-max-bytes"]
  if (typeof bytes === "number") {
    rules.most = bytes
    rules.bytes = true
  }
  const fallback = read.default
  if (typeof fallback === "number" || (typeof fallback === "string" && fallback !== "")) rules.fallback = fallback
  if (Object.hasOwn(read, "default")) rules.initial = fallback
  const words = closedWords(property)
  if (words.length > 0) rules.choices = words
  return rules
}

// The closed words of a property: its enum, or the enum of its items for an
// array, such as outbound_proxy_for. A null of a nullable enum is no word.
function closedWords(property: Property): string[] {
  const items = isObject(property.items) ? property.items : {}
  const words = Array.isArray(property.enum) ? property.enum : Array.isArray(items.enum) ? items.enum : []
  return words.filter((word): word is string => typeof word === "string")
}

function limitKeys(property: Property): [string, string] {
  const types = Array.isArray(property.type) ? property.type : [property.type]
  if (types.includes("array")) return ["minItems", "maxItems"]
  if (types.includes("string")) return ["minLength", "maxLength"]
  return ["minimum", "maximum"]
}

// The property of the read schema for a key of the body. "zones.retry" is
// the property retry of the schema that the zones property refers to.
function readProperty(spec: OpenApiDocument, schema: string, key: string): Property {
  const [head = "", tail] = key.split(".", 2)
  const property = propertiesOf(spec, schema)[head]
  if (!isObject(property)) return {}
  if (tail === undefined) return property
  const target = refOf(property)
  if (target === undefined) return {}
  const inner = propertiesOf(spec, target)[tail]
  return isObject(inner) ? inner : {}
}

// The name of the schema that a property refers to, directly or in one of
// oneOf, anyOf and allOf.
function refOf(property: Property): string | undefined {
  const parts = [property, ...["oneOf", "anyOf", "allOf"].flatMap((name) => listOf(property[name]))]
  for (const part of parts) {
    const ref = part.$ref
    if (typeof ref === "string" && ref.startsWith("#/components/schemas/")) return ref.slice(21)
  }
  return undefined
}

function propertiesOf(spec: OpenApiDocument, schema: string): Property {
  const properties = spec.components?.schemas?.[schema]?.properties
  return isObject(properties) ? properties : {}
}

function listOf(value: unknown): Property[] {
  return Array.isArray(value) ? value.filter(isObject) : []
}

function isObject(value: unknown): value is Property {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}
