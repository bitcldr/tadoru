// A probe of the types of the routes, for tsc alone: the test runner loads only *.test.ts, so this
// file never runs. Each line under @ts-expect-error must fail the type check. If the route table
// loses the type of its paths, such as with the array form of addChildren, a link takes any
// string, the line no longer fails, and tsc reports the unused @ts-expect-error.
import { NavLink } from "@/components/nav/link"

export function RouteProbe() {
  return (
    <>
      {/* @ts-expect-error: no route has this path. */}
      <NavLink to="/nowhere/">a</NavLink>
      {/* @ts-expect-error: the page of a zone needs its id. */}
      <NavLink to="/zones/$id/">b</NavLink>
      {/* @ts-expect-error: the query log has no range of five years. */}
      <NavLink to="/queries/" search={{ range: "5y" }}>
        c
      </NavLink>
      <NavLink to="/zones/$id/" params={{ id: "home-arpa" }}>
        d
      </NavLink>
    </>
  )
}
