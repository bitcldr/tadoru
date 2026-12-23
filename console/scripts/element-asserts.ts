// The lint rule that no assert of a test takes an element of the page. A failed assert prints its
// values, and an element of happy-dom holds the whole page: the print takes all the memory of the
// machine and gives no message. A test compares a text, a number or a boolean of the element.
import type { Rule } from "eslint"
import ts from "typescript"

// The services that the parser of typescript-eslint adds to a file with types.
type Services = {
  program: ts.Program | null
  esTreeNodeToTSNodeMap: { get: (node: unknown) => ts.Node }
}

// The files that declare the asserts of node:assert.
const ASSERT_FILE = /\/@types\/node\/assert(\/strict)?\.d\.ts$/

// The asserts that print no value that they get. ok, which assert() is too, prints the source line,
// and it fails only on a value that is no object. The others print an error.
const SAFE = new Set(["ok", "assert", "strict", "throws", "doesNotThrow", "rejects", "doesNotReject"])

// The types of the page that keep their element in a field that the types do not show. A print shows
// that field too.
const HIDES_NODE = new Set(["EventTarget", "Event", "DOMTokenList", "CSSStyleDeclaration", "ValidityState"])

// How deep the rule looks into the properties of a value.
const DEPTH = 3

export const elementAsserts: Rule.RuleModule = {
  meta: {
    type: "problem",
    schema: [],
    messages: {
      element:
        "A failed assert prints this element and the whole page with it. Compare a text, a number or a boolean of it.",
    },
  },
  create(context) {
    const services = context.sourceCode.parserServices as Partial<Services>
    if (!services.program || !services.esTreeNodeToTSNodeMap) {
      throw new Error("The rule element-asserts needs the types of the file.")
    }
    const checker = services.program.getTypeChecker()
    const nodes = services.esTreeNodeToTSNodeMap

    // True where a print of a value of this type prints a node of the page. A property that is
    // a function prints as its name alone. seen holds how deep the rule looked into each type.
    function holdsNode(type: ts.Type, at: ts.Node, depth: number, seen: Map<ts.Type, number>): boolean {
      if ((seen.get(type) ?? -1) >= depth) return false
      seen.set(type, depth)
      const inner = (part: ts.Type) => holdsNode(part, at, depth, seen)
      if (type.isUnionOrIntersection()) return type.types.some(inner)
      if ((type.flags & ts.TypeFlags.TypeParameter) !== 0) {
        const constraint = checker.getBaseConstraintOfType(type)
        return constraint !== undefined && inner(constraint)
      }
      if (type.getProperty("nodeType") && type.getProperty("ownerDocument")) return true
      if (HIDES_NODE.has(type.getSymbol()?.name ?? "")) return true
      // A list, such as an array, a tuple or a NodeList.
      const item = type.getNumberIndexType()
      if (item && !type.isStringLiteral() && inner(item)) return true
      // The values of a Map, a Set or a promise.
      if ("target" in type && checker.getTypeArguments(type as ts.TypeReference).some(inner)) return true
      if (depth === 0 || type.getCallSignatures().length > 0) return false
      return type
        .getProperties()
        .some((property) => holdsNode(checker.getTypeOfSymbolAtLocation(property, at), at, depth - 1, seen))
    }

    return {
      CallExpression(node) {
        const call = nodes.get(node) as ts.CallExpression
        const declaration = checker.getResolvedSignature(call)?.declaration
        if (!declaration || !ASSERT_FILE.test(declaration.getSourceFile().fileName)) return
        const name = "name" in declaration ? (declaration.name as ts.Identifier | undefined)?.text : undefined
        if (name && SAFE.has(name)) return
        for (const argument of node.arguments) {
          const at = nodes.get(argument)
          const type = checker.getTypeAtLocation(at)
          if (holdsNode(type, at, DEPTH, new Map())) context.report({ node: argument, messageId: "element" })
        }
      },
    }
  },
}
