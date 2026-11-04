// The name of the file that "Download zone file" saves. The design is in
// docs/06-serve/01-zones.md.
import { withoutFinalDot } from "../../lib/record-line.ts"

// A character that a file name cannot hold on some system, or that is a
// control character.
const UNSAFE = /[\\/:*?"<>|\u0000-\u001f]/g

// "home.arpa." gives "home.arpa.zone". The root zone has no name, so it gives
// "root.zone".
export function zoneFileName(name: string): string {
  const bare = withoutFinalDot(name).replace(UNSAFE, "_")
  return `${bare === "" ? "root" : bare}.zone`
}
