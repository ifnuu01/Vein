/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  plugins: [tailwindcss(), svelte()],
  test: {
    include: ['src/**/*.test.ts']
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    // The daemon CSP has no font-src/data: allowance: never inline assets as data: URIs.
    assetsInlineLimit: 0
  },
  server: {
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:14711',
        ws: true
      }
    }
  }
});
