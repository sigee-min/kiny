import { createHash } from 'node:crypto'
import { readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'

const at = (p: string) => fileURLToPath(new URL(p, import.meta.url))

// kiny embeds these files and sends them compressed as they are. The hash in
// their address lets browsers keep them until they change.
const gzip = (): Plugin => ({
  name: 'gzip',
  apply: 'build',
  closeBundle() {
    let html = readFileSync(at('dist/index.html'), 'utf8')
    for (const f of readdirSync(at('dist')).filter((f) => /\.(js|css)$/.test(f))) {
      const text = readFileSync(at(`dist/${f}`))
      html = html.replace(`/kiny/${f}`, `/kiny/${f}?v=${createHash('sha256').update(text).digest('hex').slice(0, 12)}`)
      writeFileSync(at(`dist/${f}.gz`), gzipSync(text, { level: 9 }))
      rmSync(at(`dist/${f}`))
    }
    writeFileSync(at('dist/index.html'), html)
  },
})

export default defineConfig({
  base: '/kiny/',
  plugins: [react(), tailwindcss(), gzip()],
  resolve: { alias: { '@': at('src') } },
  build: {
    target: 'es2023',
    modulePreload: false,
    chunkSizeWarningLimit: 700,
    assetsInlineLimit: 0,
    rollupOptions: { output: { entryFileNames: 'app.js', assetFileNames: 'app[extname]', codeSplitting: false } },
  },
})
