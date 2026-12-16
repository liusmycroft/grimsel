import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api/dbox': {
        target: process.env.VITE_DBOX_PROXY_TARGET || 'http://127.0.0.1:8080',
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api\/dbox/, '/v1'),
      },
      '/api/analyzer': {
        target: process.env.VITE_ANALYZER_PROXY_TARGET || 'http://127.0.0.1:8081',
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api\/analyzer/, '/v1/analyzer'),
      },
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
  },
});
