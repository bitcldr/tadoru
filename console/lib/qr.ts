import { encode } from "uqr"

// The modules of the QR code of a link, row by row, where true is dark. It has no light edge: the element that draws
// it adds one. The level "M" still reads with a seventh of the code hidden, for example by a reflection.
export function qrRows(link: string): boolean[][] {
  return encode(link, { ecc: "M", border: 0 }).data
}
