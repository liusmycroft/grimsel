import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const localModules = path.resolve(__dirname, 'node_modules');

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@grimsel-web': path.resolve(__dirname, '../../web/src'),
      react: path.resolve(localModules, 'react'),
      'react-dom': path.resolve(localModules, 'react-dom'),
      'lucide-react': path.resolve(localModules, 'lucide-react'),
      '@monaco-editor/react': path.resolve(localModules, '@monaco-editor/react'),
      'monaco-editor': path.resolve(localModules, 'monaco-editor'),
    },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    include: ['src/**/*.test.{ts,tsx}'],
  },
});
