import { useEffect, useRef, useState } from "react"

// How long the field waits after the last key before the server searches. A search
// is work for the server, so a page does not start one for each letter.
const SEARCH_WAIT_MS = 300

// The text of a search field whose list the server searches: the text of the field at once, and the
// text of the address after a pause. The address takes the last text
// alone. A text that comes from the address, such as with Back, takes the field. So does the text of
// the address when `place` changes, such as the open name of the cache page: a text that still waits
// belongs to the place before.
export function useSearchText(value: string, place: string, onSettled: (text: string) => void) {
  const [text, setText] = useState(value)
  const [seen, setSeen] = useState(value)
  const [sent, setSent] = useState(value)
  const [at, setAt] = useState(place)
  if (place !== at) {
    setAt(place)
    setSeen(value)
    setSent(value)
    setText(value)
  } else if (value !== seen) {
    setSeen(value)
    if (value !== sent) {
      setSent(value)
      setText(value)
    }
  }
  const settle = useRef(onSettled)
  useEffect(() => {
    settle.current = onSettled
  })
  useEffect(() => {
    if (text === sent) return
    const timer = setTimeout(() => {
      setSent(text)
      settle.current(text)
    }, SEARCH_WAIT_MS)
    return () => clearTimeout(timer)
  }, [text, sent])
  return [text, setText] as const
}
