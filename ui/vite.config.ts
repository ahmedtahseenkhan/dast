import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Ports come from the project's own block (see docker-compose.yml): the dockerised
// dashboard is 27310 and the API 27311, so the dev server takes 27314 and can run
// beside both. strictPort makes a busy port an error instead of a silent hop to
// another port, which would then sit outside the API's CORS list.
const DEV_PORT = Number(process.env.DAST_UI_DEV_PORT || 27314)
const API_PORT = process.env.DAST_API_PORT || '27311'

// In dev, calls to /api/* are proxied to the control-plane API so there is no CORS
// dance. In a container build, set VITE_API_BASE to the API's browser-reachable URL.
export default defineConfig({
  plugins: [react()],
  server: {
    port: DEV_PORT,
    strictPort: true,
    proxy: {
      '/api': {
        target: process.env.VITE_PROXY_TARGET || `http://localhost:${API_PORT}`,
        changeOrigin: true,
        rewrite: (p) => p.replace(/^\/api/, ''),
      },
    },
  },
  preview: {
    port: DEV_PORT,
    strictPort: true,
  },
})
