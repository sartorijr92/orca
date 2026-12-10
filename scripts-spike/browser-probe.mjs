// Throwaway spike: does the installed browser decrypt a COPIED profile's v20 cookies when relaunched
// headless with remote debugging (PR3), and what read strategy works against a Cookies DB the running
// browser holds open (PR2)? Browser path is argv[2], a label argv[3].
import { spawn } from 'node:child_process'
import { cpSync, existsSync, mkdtempSync, openSync, closeSync, copyFileSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'

const require = createRequire(import.meta.url)
const CDP = require('chrome-remote-interface')
const { DatabaseSync } = require('node:sqlite')

const browserPath = process.argv[2]
const label = process.argv[3] ?? 'browser'
// Persistent (has an expiry) so the browser writes it to the on-disk Cookies DB, not just memory.
const COOKIE = {
  name: 'spike_sess',
  value: 'logged-in-42',
  domain: 'example.org',
  url: 'https://example.org/',
  expires: Math.floor(Date.now() / 1000) + 365 * 24 * 3600
}

function launch(userDataDir, port, extraArgs = []) {
  const args = [
    `--user-data-dir=${userDataDir}`,
    `--remote-debugging-port=${port}`,
    '--headless=new',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-sync',
    ...extraArgs
  ]
  const child = spawn(browserPath, args, { stdio: 'ignore' })
  return child
}

async function connect(userDataDir, port, timeoutMs = 20000) {
  const portFile = join(userDataDir, 'DevToolsActivePort')
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    try {
      const chosen = Number(readFileSync(portFile, 'utf8').split('\n')[0])
      if (chosen > 0) {
        return await CDP({ port: chosen })
      }
    } catch {}
    await sleep(200)
  }
  // Fall back to the fixed port if the file never appeared.
  return await CDP({ port })
}

async function main() {
  if (!existsSync(browserPath)) {
    console.log(`RESULT ${label}: SKIP (browser not found at ${browserPath})`)
    return
  }
  const root = mkdtempSync(join(tmpdir(), `spike-${label}-`))
  const profile1 = join(root, 'p1')
  const profile2 = join(root, 'p2')

  // 1) Seed a cookie in profile1 so the browser writes and encrypts it to disk.
  const t0 = Date.now()
  const b1 = launch(profile1, 9400)
  const c1 = await connect(profile1, 9400)
  await c1.Network.enable()
  const setResult = await c1.Network.setCookie(COOKIE)
  console.log(`[${label}] Network.setCookie success=${setResult?.success}`)
  await sleep(1000)
  // A clean CDP Browser.close flushes the cookie store to disk; kill is the fallback.
  try { await c1.Browser.close() } catch { b1.kill() }
  await c1.close().catch(() => {})
  await sleep(2500)
  if (!b1.killed) b1.kill()
  await sleep(500)

  // 2) Inspect the on-disk encryption version (v10 legacy vs v20 app-bound).
  const cookiesDb = existsSync(join(profile1, 'Default', 'Network', 'Cookies'))
    ? join(profile1, 'Default', 'Network', 'Cookies')
    : join(profile1, 'Default', 'Cookies')
  let version = 'unknown'
  let encLen = 0
  try {
    const db = new DatabaseSync(cookiesDb, { readOnly: true })
    const row = db.prepare('SELECT encrypted_value FROM cookies WHERE name = ?').get(COOKIE.name)
    db.close()
    const enc = row?.encrypted_value
    if (enc && enc.length >= 3) {
      version = Buffer.from(enc.subarray(0, 3)).toString('latin1')
      encLen = enc.length
    }
  } catch (error) {
    version = `read-error: ${String(error).slice(0, 120)}`
  }
  console.log(`[${label}] on-disk cookie encryption version: ${version} (encrypted_value ${encLen} bytes)`)

  // 3) Relaunch the browser on a COPY of the profile and read the cookie back decrypted via CDP.
  cpSync(profile1, profile2, { recursive: true })
  const tCopy = Date.now()
  const b2 = launch(profile2, 9401)
  const c2 = await connect(profile2, 9401)
  await c2.Network.enable()
  const { cookies } = await c2.Storage.getCookies()
  const found = cookies.find((c) => c.name === COOKIE.name)
  await c2.close()
  b2.kill()
  const decryptedOk = found?.value === COOKIE.value
  const elapsed = Date.now() - t0
  const relaunchMs = Date.now() - tCopy
  console.log(`[${label}] copied-profile relaunch read back value="${found?.value}" expected="${COOKIE.value}" ok=${decryptedOk}`)
  console.log(`[${label}] timing: total=${elapsed}ms relaunch+read=${relaunchMs}ms`)

  // 4) Locked-DB (PR2): hold the Cookies DB open the way a running browser does, then probe reads.
  const b3 = launch(join(root, 'p3hold'), 9402)
  await connect(join(root, 'p3hold'), 9402).then((c) => c.close()).catch(() => {})
  const heldDb = existsSync(join(root, 'p3hold', 'Default', 'Network', 'Cookies'))
    ? join(root, 'p3hold', 'Default', 'Network', 'Cookies')
    : join(root, 'p3hold', 'Default', 'Cookies')
  await sleep(500)
  const strategies = {}
  // a) fs.copyFile (what the current snapshot does)
  try { copyFileSync(heldDb, join(root, 'copy-a')); strategies.copyFile = 'OK' }
  catch (e) { strategies.copyFile = `FAIL ${String(e.code || e).slice(0, 40)}` }
  // b) node:sqlite read-only open of the live file
  try { const d = new DatabaseSync(heldDb, { readOnly: true }); d.prepare('SELECT count(*) FROM cookies').get(); d.close(); strategies.sqliteReadOnly = 'OK' }
  catch (e) { strategies.sqliteReadOnly = `FAIL ${String(e.message || e).slice(0, 60)}` }
  // c) sqlite immutable open via file: URI
  try { const d = new DatabaseSync(`file:${heldDb.replaceAll('\\', '/')}?immutable=1`, { readOnly: true }); d.prepare('SELECT count(*) FROM cookies').get(); d.close(); strategies.sqliteImmutable = 'OK' }
  catch (e) { strategies.sqliteImmutable = `FAIL ${String(e.message || e).slice(0, 60)}` }
  // d) plain shared-read handle open (fs.open) + read first bytes
  try { const fd = openSync(heldDb, 'r'); closeSync(fd); strategies.fsOpenRead = 'OK' }
  catch (e) { strategies.fsOpenRead = `FAIL ${String(e.code || e).slice(0, 40)}` }
  b3.kill()
  console.log(`[${label}] locked-DB strategies (browser still running): ${JSON.stringify(strategies)}`)

  const pass = decryptedOk
  console.log(`\nRESULT ${label}: ${pass ? 'PASS' : 'FAIL'} version=${version} decryptedCopiedProfile=${decryptedOk}`)
  process.exitCode = pass ? 0 : 1
}

main().catch((error) => {
  console.log(`RESULT ${label}: ERROR ${String(error).slice(0, 300)}`)
  process.exitCode = 1
})
