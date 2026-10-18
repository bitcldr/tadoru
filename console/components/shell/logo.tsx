// The mark of Tadoru, from site/assets/mark.svg of the server repository.
// The path takes the color of the text, so the mark works in both themes.
// The dot keeps the red of the brand, the brand token of app/globals.css.
export function LogoMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" aria-hidden="true" className={className}>
      <path
        fill="currentColor"
        d="M13.5 20.5H37.5A3.5 3.5 0 0 1 37.5 27.5H13.5A3.5 3.5 0 0 1 13.5 20.5ZM20.0 10A3.5 3.5 0 0 1 27.0 10V39Q27.0 46.5 34.5 46.5H37.5A3.5 3.5 0 0 1 37.5 53.5H34.5Q20.0 53.5 20.0 39Z"
      />
      <circle cx="48" cy="50" r="5.5" className="fill-brand" />
    </svg>
  )
}
