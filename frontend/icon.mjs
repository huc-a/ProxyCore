import { Resvg } from '@resvg/resvg-js'
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
const root = new URL('../assets/', import.meta.url)
mkdirSync(root, { recursive: true })
const svg = readFileSync(new URL('./public/proxycore.svg', import.meta.url))
writeFileSync(new URL('ProxyCore.png', root), new Resvg(svg).render().asPng())
