/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: process.env.VITE_GATEWAY_ORIGIN || 'http://127.0.0.1:14000',
        changeOrigin: true,
        ws: true,
      },
      '/mcp': {
        target: process.env.VITE_MCP_ORIGIN || 'http://127.0.0.1:14001',
        changeOrigin: true,
      },
      '/odoo': {
        target: process.env.VITE_ODOO_ORIGIN || 'http://127.0.0.1:18069',
        changeOrigin: true,
      },
    },
  },
  build: {
    target: 'es2022',
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks: {
          vendor: ['react', 'react-dom', 'react-router-dom'],
          icons: ['lucide-react'],
        },
      },
    },
  },
  test: {
    environment: 'happy-dom',
    globals: true,
    setupFiles: ['./src/__tests__/setup.ts'],
    css: true,
  },
});
