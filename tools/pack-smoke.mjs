#!/usr/bin/env node
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const { name, version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
const withoutReact = {
  '/app-connect': 'verifyAppConnectCandidate',
  '/passkey-vault': 'PasskeyVault',
}
const withReact = { '': 'PlatformAuthController' }

function importChecks(entries) {
  return Object.entries(entries).flatMap(([subpath, symbol]) => {
    const specifier = JSON.stringify(name + subpath)
    const expect = `if (typeof m.${symbol} !== 'function') throw new Error(${JSON.stringify(`${name}${subpath} is missing ${symbol}`)})`
    return [
      ['--input-type=module', '-e', `const m = await import(${specifier}); ${expect}`],
      ['--input-type=commonjs', '-e', `const m = require(${specifier}); ${expect}`],
    ]
  })
}

const work = mkdtempSync(join(tmpdir(), 'platform-auth-pack-'))
try {
  execFileSync('npm', ['pack', '--pack-destination', work], { cwd: root, stdio: 'inherit' })
  const filename = `${name.replace(/^@/, '').replace('/', '-')}-${version}.tgz`
  writeFileSync(join(work, 'package.json'), JSON.stringify({ name: 'pack-smoke', private: true }))
  const install = (...specs) => execFileSync('npm', ['install', '--no-audit', '--no-fund', ...specs], { cwd: work, stdio: 'inherit' })
  const run = (checks) => checks.forEach((args) => execFileSync(process.execPath, args, { cwd: work, stdio: 'inherit' }))

  install(join(work, filename))
  const reactFree = importChecks(withoutReact)
  run(reactFree)
  install('react@18', 'react-dom@18')
  const reactChecks = importChecks(withReact)
  run(reactChecks)
  const checks = [...reactFree, ...reactChecks]
  console.log(`${filename}: ${checks.length} import checks passed on Node ${process.version}`)
} finally {
  rmSync(work, { recursive: true, force: true })
}
