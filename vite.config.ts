import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';
import { gardaDocs } from './src/docs/vitePlugin.ts';

export default defineConfig({
  plugins: [react(), gardaDocs()],
  build: {
    outDir: 'dist/client',
    emptyOutDir: true,
    target: 'es2022',
    sourcemap: false,
  },
});
