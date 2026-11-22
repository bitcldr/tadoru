// Sets the theme on <html> before the first paint, so a reload in the dark
// theme shows no light frame. The rules are those of lib/theme.ts. This is a
// file, not an inline script, so the content security policy allows it with
// 'self' and needs no hash.
;(function () {
  var theme = null
  // A browser can refuse web storage. Then the page follows the system.
  try {
    theme = localStorage.getItem("theme")
  } catch {}
  if (theme !== "light" && theme !== "dark") {
    theme = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"
  }
  var root = document.documentElement
  root.classList.remove("light", "dark")
  root.classList.add(theme)
  // Set through the DOM, which the policy allows, and not as a style
  // attribute, which the content security policy refuses.
  root.style.colorScheme = theme
})()
