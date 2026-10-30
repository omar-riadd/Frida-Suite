import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

function offlineCspPlugin(): Plugin {
  return {
    name: 'offline-csp',
    apply: 'build',
    transformIndexHtml(html) {
      const csp = "default-src 'self'; connect-src 'none'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none';";
      return html.replace(
        '<head>',
        `<head>\n    <meta http-equiv="Content-Security-Policy" content="${csp}">`,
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
