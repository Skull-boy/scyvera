import { defineConfig } from 'astro/config';
import tailwindcss from '@tailwindcss/vite';

// GitHub Pages project site by default. Set SITE_BASE=/ for a custom domain.
const base = process.env.SITE_BASE ?? '/scyvera';

export default defineConfig({
  site: process.env.SITE_URL ?? 'https://skull-boy.github.io',
  base,
  trailingSlash: 'always',
  vite: {
    plugins: [tailwindcss()],
  },
});
