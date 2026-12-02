import tailwindcss from "@tailwindcss/vite"
import react from "@vitejs/plugin-react"
import { fileURLToPath } from "node:url"
import { defineConfig, loadEnv, type Plugin } from "vite"

import en from "./i18n/locales/en/common.json" with { type: "json" }

const ROOT = fileURLToPath(new URL(".", import.meta.url))

// The title and the description of index.html come from the English strings, so the text stays in
// one file. The plugin escapes them for HTML.
function appText(): Plugin {
  const escape = (text: string) =>
    text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;")
  return {
    name: "tadoru-app-text",
    transformIndexHtml: (html) =>
      html.replace("%APP_NAME%", escape(en.app.name)).replace("%APP_DESCRIPTION%", escape(en.app.description)),
  }
}

// The build preloads the two fonts of app/fonts.css, as next/font did, so the text does not show
// in a fallback font first. Their names hold a hash, so the links go in after the build names
// them. A <link> is no script, so the policy needs no hash.
function preloadFonts(): Plugin {
  return {
    name: "tadoru-preload-fonts",
    transformIndexHtml: {
      order: "post",
      handler: (_html, { bundle }) =>
        Object.keys(bundle ?? {})
          .filter((file) => file.endsWith(".woff2"))
          .sort()
          .map((file) => ({
            tag: "link",
            attrs: { rel: "preload", href: `/${file}`, as: "font", type: "font/woff2", crossorigin: "" },
            injectTo: "head",
          })),
    },
  }
}

// Tadoru embeds the build and serves it at `/` on `console_listen`, beside the `/api` routes. So
// the browser calls `/api` on its own origin. The dev server forwards `/api` to TADORU_API_URL of
// .env.local, so the browser sees one origin there too. The name has no VITE_ prefix, so Vite
// never puts it in the code of the browser.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, ROOT, "")
  return {
    plugins: [react(), tailwindcss(), appText(), preloadFonts()],
    resolve: { alias: [{ find: /^@\//, replacement: ROOT }] },
    // `changeOrigin: false` passes on the `Host` that the browser sent. The short form of a string
    // sets it to true, and then every request names `127.0.0.1:8080`, so the server cannot tell a
    // page that makes its own name resolve to `127.0.0.1` from the console.
    server: { proxy: { "/api": { target: env.TADORU_API_URL ?? "http://127.0.0.1:8080", changeOrigin: false } } },
    build: {
      outDir: "out",
      sourcemap: false,
      // The policy `default-src 'self'` refuses a font or an image from a `data:` address, so
      // Vite inlines no file.
      assetsInlineLimit: 0,
    },
  }
})
