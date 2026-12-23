import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Fixed loopback only; no forwarding to arbitrary remote destinations.
const proxy = { '/api/v1/demo': { target: 'http://127.0.0.1:8000', changeOrigin: false } }
export default defineConfig({
  plugins: [react()],
  server: { host: '127.0.0.1', proxy },
  preview: { host: '127.0.0.1', proxy },
})
