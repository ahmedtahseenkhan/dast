import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// In dev, calls to /api/* are proxied to the control-plane API so there is no CORS
// dance. In a container build, set VITE_API_BASE to the API's browser-reachable URL.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 45173,
    proxy: {
      '/api': {
        target: process.env.VITE_PROXY_TARGET || 'http://localhost:48000',
        changeOrigin: true,
        rewrite: (p) => p.replace(/^\/api/, ''),
      },
    },
  },
})
