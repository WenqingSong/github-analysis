import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

const backend = process.env.REPOLENS_PROXY_URL || 'http://127.0.0.1:8000';
const paths = ['/api', '/docs', '/redoc', '/openapi.json'];
const proxy = Object.fromEntries(paths.map((path) => [path, { target: backend }]));

export default defineConfig({
  plugins: [react()],
  server: { proxy },
  preview: { proxy },
});
