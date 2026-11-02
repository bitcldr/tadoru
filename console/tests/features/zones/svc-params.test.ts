import assert from "node:assert/strict"
import { test } from "node:test"

import { sameData } from "../../../features/zones/records-draft.ts"
import { dataWords } from "../../../features/zones/record-text.ts"
import {
  aliasParams,
  nextKey,
  paramErrors,
  paramsData,
  paramsOf,
  type SvcParam,
} from "../../../features/zones/svc-params.ts"

// The key of the error of each field, by its path.
const keys = (errors: ReturnType<typeof paramErrors>) =>
  Object.fromEntries(Object.entries(errors).map(([path, phrase]) => [path, phrase?.key]))

test("each key stands once, and each value has the format of its key", () => {
  assert.deepEqual(
    keys(
      paramErrors("1", [
        { key: "alpn", value: "h2" },
        { key: "alpn", value: "h3" },
        { key: "port", value: "65536" },
      ]),
    ),
    { "params.1.key": "zones.fields.keyTwice", "params.2.value": "zones.fields.number" },
  )
  const one = (key: SvcParam["key"], value: string) =>
    keys(
      paramErrors("1", [
        { key, value },
        { key: key === "alpn" ? "port" : "alpn", value: key === "alpn" ? "443" : "h2" },
      ]),
    )["params.0.value"]
  assert.equal(one("alpn", ""), "zones.fields.empty")
  assert.equal(one("alpn", "h2,,h3"), "zones.fields.alpnBad")
  // The server takes these in quotes, so the browser does too.
  assert.equal(one("alpn", 'h"2, h 2'), undefined)
  assert.equal(one("alpn", "h(2;x\\"), undefined)
  assert.equal(one("alpn", "é".repeat(127)), undefined)
  assert.equal(one("alpn", "é".repeat(128)), "zones.fields.alpnBad")
  assert.equal(one("alpn", "a".repeat(256)), "zones.fields.alpnBad")
  assert.equal(one("alpn", `${"a".repeat(255)}, h2`), undefined)
  assert.equal(one("port", "0"), undefined)
  assert.equal(one("port", "8\\443"), "zones.fields.number")
  assert.equal(one("mandatory", "alpn"), undefined)
  assert.equal(one("mandatory", "alpn,ech"), "zones.fields.mandatoryRow")
  assert.equal(one("mandatory", "alpn,foo"), "zones.fields.mandatoryBad")
  assert.equal(one("mandatory", "key01"), "zones.fields.mandatoryBad")
  assert.equal(one("mandatory", "key65536"), "zones.fields.mandatoryBad")
  assert.equal(one("mandatory", "alpn,mandatory"), "zones.fields.mandatorySelf")
  assert.equal(one("mandatory", "key0"), "zones.fields.mandatorySelf")
  assert.equal(one("mandatory", "alpn,key1"), "zones.fields.mandatoryTwice")
  assert.deepEqual(paramErrors("1", [{ key: "mandatory", value: "alpn, alpn" }])["params.0.value"], {
    key: "zones.fields.mandatoryTwice",
    values: { key: "alpn" },
  })
})

test("a service needs the keys that mandatory names, and alpn beside no-default-alpn", () => {
  const params: SvcParam[] = [
    { key: "mandatory", value: "port" },
    { key: "no-default-alpn", value: "" },
  ]
  assert.deepEqual(keys(paramErrors("1", params)), {
    "params.0.value": "zones.fields.mandatoryRow",
    "params.1.key": "zones.fields.noAlpn",
  })
  assert.deepEqual(paramErrors("1", params)["params.0.value"]?.values, { key: "port" })
  const whole: SvcParam[] = [...params, { key: "port", value: "443" }, { key: "alpn", value: "h2" }]
  assert.deepEqual(paramErrors("1", whole), {})
})

test("an alias with parameters has the note and no error of a service", () => {
  const params: SvcParam[] = [
    { key: "mandatory", value: "port" },
    { key: "no-default-alpn", value: "" },
  ]
  assert.deepEqual(paramErrors("0", params), {})
  assert.equal(aliasParams("0", params), true)
  assert.equal(aliasParams(" 0 ", params), true)
  assert.equal(aliasParams("1", params), false)
  assert.equal(aliasParams("0", []), false)
  assert.equal(aliasParams("", params), false)
  // The format of mandatory holds in an alias too.
  assert.deepEqual(keys(paramErrors("0", [{ key: "mandatory", value: "mandatory" }])), {
    "params.0.value": "zones.fields.mandatorySelf",
  })
})

test("a new row takes the first key that no row holds", () => {
  assert.equal(nextKey([]), "alpn")
  assert.equal(nextKey([{ key: "alpn", value: "" }]), "port")
  const all: SvcParam[] = ["alpn", "port", "no-default-alpn", "mandatory"].map((key) => ({
    key: key as SvcParam["key"],
    value: "",
  }))
  assert.equal(nextKey(all.slice(0, 3)), "mandatory")
  assert.equal(nextKey(all), null)
})

test("a protocol that cannot stand bare puts the list in quotes, as the server writes it", () => {
  const alpn = (value: string) => paramsData([{ key: "alpn", value }])
  assert.deepEqual(alpn(" h3, h2 "), ["alpn=h3,h2"])
  // The list escapes the backslash, and the quotes escape it once more.
  assert.deepEqual(alpn("h\\2, h2"), ['alpn="h\\\\\\\\2,h2"'])
  assert.deepEqual(alpn('a"b,c d;(e)'), ['alpn="a\\"b,c d;(e)"'])
  assert.deepEqual(alpn("café"), ['alpn="caf\\195\\169"'])
  // A port that reads loses its leading zeros, and one that does not stays.
  assert.deepEqual(paramsData([{ key: "port", value: " 08443 " }]), ["port=8443"])
  assert.deepEqual(paramsData([{ key: "port", value: "x1" }]), ["port=x1"])
})

test("the rows read only a list of alpn that stands bare", () => {
  const rows = (data: string) => {
    const words = dataWords(data)
    return words === null ? null : paramsOf(words)
  }
  assert.deepEqual(rows("alpn=h2,,h3 port=443"), [
    { key: "alpn", value: "h2,,h3" },
    { key: "port", value: "443" },
  ])
  assert.equal(rows("alpn=café"), null)
  assert.equal(rows(`alpn=${"a".repeat(256)}`), null)
  assert.equal(rows('alpn="h2"'), null)
})

test("the target compares without regard to case, and the parameters as written", () => {
  assert.ok(sameData("HTTPS", "1 SVC.Home.Arpa. alpn=h2", "1 svc.home.arpa. alpn=h2"))
  assert.ok(sameData("SVCB", "1 svc.home.arpa. alpn=h2", "1 Svc.home.arpa. alpn=h2"))
  assert.ok(!sameData("HTTPS", "1 svc.home.arpa. alpn=H2", "1 svc.home.arpa. alpn=h2"))
})
