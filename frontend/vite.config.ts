import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'path';

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  server: {
    port: 5178,
    host: '0.0.0.0',
    proxy: {
      '/api': {
        target: process.env.VITE_SECURITY_BACKEND_URL || 'http://localhost:8027',
        changeOrigin: true,
      },
      '/security': {
        target: process.env.VITE_SECURITY_BACKEND_URL || 'http://localhost:8027',
        changeOrigin: true,
      },
      '/v1/meta': {
        target: process.env.VITE_SECURITY_BACKEND_URL || 'http://localhost:8027',
        changeOrigin: true,
      },
      '/health': {
        target: process.env.VITE_SECURITY_BACKEND_URL || 'http://localhost:8027',
        changeOrigin: true,
      },
      '/metrics': {
        target: process.env.VITE_SECURITY_BACKEND_URL || 'http://localhost:8027',
        changeOrigin: true,
      },
    },
  },
});
