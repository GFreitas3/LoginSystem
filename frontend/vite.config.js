import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Em desenvolvimento (npm run dev → http://localhost:5173) os pedidos à API
// são reencaminhados para o FastAPI, por isso não é preciso CORS.
const api = 'http://127.0.0.1:8000'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: { '/auth': api, '/users': api, '/2fa': api },
  },
  build: { outDir: 'dist', emptyOutDir: true },
})
