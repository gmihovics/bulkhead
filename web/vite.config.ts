/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The build is embedded into bulkhead-web (internal/web/dist).
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: '../internal/web/dist',
    emptyOutDir: true, // public/.gitkeep is copied back: go:embed needs a file
    // Served from localhost, so one bundle is fine.
    chunkSizeWarningLimit: 1500,
  },
  server: {
    // `npm run dev` against a running bulkhead-web: BULKHEAD_WEB=http://127.0.0.1:7400
    proxy: { '/api': process.env.BULKHEAD_WEB ?? 'http://127.0.0.1:7400' },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test-setup.ts'],
  },
});
