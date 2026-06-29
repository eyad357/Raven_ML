import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/analyze':      { target: 'http://127.0.0.1:5000', changeOrigin: true },
      '/health':       { target: 'http://127.0.0.1:5000', changeOrigin: true },
      '/status':       { target: 'http://127.0.0.1:5000', changeOrigin: true },
      '/yara-rules':   { target: 'http://127.0.0.1:5000', changeOrigin: true },
      '/quarantine':   { target: 'http://127.0.0.1:5000', changeOrigin: true },
      '/remove-threat':{ target: 'http://127.0.0.1:5000', changeOrigin: true },
    },
  },
  build: {
    outDir: 'dist',
    rollupOptions: {
      output: {
        manualChunks: { vendor: ['react','react-dom'] },
      },
    },
  },
})