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
  define: {
    'process.env.NODE_ENV': JSON.stringify('production'),
  },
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
  build: {
    outDir: 'dist',
    emptyOutDir: false,
    sourcemap: false,
    cssCodeSplit: false,
    lib: {
      entry: path.resolve(__dirname, 'src/extension.ts'),
      formats: ['es'],
      fileName: () => 'extension.js',
      cssFileName: 'extension',
    },
    rollupOptions: {
      output: {
        chunkFileNames: 'assets/ext-[name]-[hash].js',
        assetFileNames: (assetInfo) => {
          if (assetInfo.names?.some((n) => n.endsWith('.css'))) {
            return 'extension.css';
          }
          return 'assets/ext-[name]-[hash][extname]';
        },
      },
    },
  },
});
