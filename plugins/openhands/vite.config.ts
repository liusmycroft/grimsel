import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const localModules = path.resolve(__dirname, 'node_modules');

export default defineConfig({
  base: './',
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@grimsel-web': path.resolve(__dirname, '../../web/src'),
      react: path.resolve(localModules, 'react'),
      'react-dom': path.resolve(localModules, 'react-dom'),
      'lucide-react': path.resolve(localModules, 'lucide-react'),
      '@monaco-editor/react': path.resolve(localModules, '@monaco-editor/react'),
      'monaco-editor': path.resolve(localModules, 'monaco-editor'),
    },
    dedupe: ['react', 'react-dom'],
  },
  server: {
    host: '127.0.0.1',
    port: 5174,
    fs: {
      allow: [path.resolve(__dirname, '../..')],
    },
    proxy: {
      '/api/dbox': {
        target: process.env.VITE_DBOX_PROXY_TARGET || 'http://127.0.0.1:8080',
        changeOrigin: true,
        rewrite: (p) => p.replace(/^\/api\/dbox/, '/v1'),
      },
      '/api/analyzer': {
        target: process.env.VITE_ANALYZER_PROXY_TARGET || 'http://127.0.0.1:8081',
        changeOrigin: true,
        rewrite: (p) => p.replace(/^\/api\/analyzer/, '/v1/analyzer'),
      },
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
  },
});
