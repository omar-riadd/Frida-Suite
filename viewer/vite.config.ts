import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

/**
 * Production CSP for the offline viewer (injected as a <meta> tag at build time).
 *
 * - connect-src 'none' is the core guarantee: the tab cannot send session data anywhere.
 * - Scripts, the parse worker and styles are all same-origin files emitted by Vite, so each
 *   directive is spelled out as 'self' instead of relying on the default-src fallback.
 * - style-src deliberately has NO 'unsafe-inline'. The only inline styling in the app is
 *   React's `style={{...}}` prop (virtualized timeline rows, progress bar width). React
 *   applies it through the CSSOM (element.style.x = ...), which CSP does not restrict;
 *   'unsafe-inline' only matters for <style> elements and style="" attributes parsed from
 *   markup, neither of which the build emits (Tailwind is extracted to a .css file).
 *   Do not render <style> tags or set style via setAttribute/HTML strings.
 * - img-src allows data: for inline SVG/data-URI images; blob: downloads (HexView
 *   "Download .bin") are navigations, not fetches, so connect-src 'none' still holds.
 */
export const OFFLINE_CSP = [
  "default-src 'self'",
  "connect-src 'none'",
  "script-src 'self'",
  "worker-src 'self'",
  "style-src 'self'",
  "font-src 'self'",
  "img-src 'self' data:",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join('; ') + ';'

export function offlineCspPlugin(): Plugin {
  return {
    name: 'offline-csp',
    apply: 'build',
    transformIndexHtml(html) {
      return html.replace(
        '<head>',
        `<head>\n    <meta http-equiv="Content-Security-Policy" content="${OFFLINE_CSP}">`,
      );
    },
  };
}

// https://vite.dev/config/
export default defineConfig({
  base: process.env.VIEWER_BASE ?? '/',
  plugins: [react(), tailwindcss(), offlineCspPlugin()],
  build: {
    modulePreload: {
      polyfill: false,
    },
  },
})
