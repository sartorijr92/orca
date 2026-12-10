// Throwaway spike: prove the native DPAPI path (PR1) works where the PowerShell Add-Type path fails.
import { execFileSync } from 'node:child_process'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const require = createRequire(import.meta.url)
const addon = require(process.argv[2]) // path to built orca_windows_security.node

const plaintext = Buffer.from('bilibili-SESSDATA=spike-value-12345', 'utf8')
const blob = Buffer.from(addon.dpapiProtectData(new Uint8Array(plaintext)))
console.log(`[native] protected ${plaintext.length} bytes -> ${blob.length} byte DPAPI blob`)
const roundtrip = Buffer.from(addon.dpapiUnprotectData(new Uint8Array(blob)))
const ok = roundtrip.equals(plaintext)
console.log(`[native] round-trip equal: ${ok}`)
const refused = addon.dpapiUnprotectData(new Uint8Array(Buffer.from('not-a-dpapi-blob-xxxxxxxx')))
console.log(`[native] non-DPAPI blob returns null (not a throw): ${refused === null}`)

// Show the origin/main approach failing under Constrained Language Mode with the SAME blob.
const script = [
  '$ErrorActionPreference = "Stop"',
  '$ExecutionContext.SessionState.LanguageMode = "ConstrainedLanguage"',
  'try { Add-Type -AssemblyName System.Security.Cryptography.ProtectedData -ErrorAction Stop }',
  'catch { try { Add-Type -AssemblyName System.Security -ErrorAction Stop } catch {} }',
  '$in = [Convert]::FromBase64String([Console]::In.ReadLine())',
  '$out = [System.Security.Cryptography.ProtectedData]::Unprotect($in, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)',
  '[Convert]::ToBase64String($out)'
].join('\n')
const scriptPath = join(mkdtempSync(join(tmpdir(), 'clm-')), 'unprotect.ps1')
writeFileSync(scriptPath, script)
let clmFailed = false
let clmOutput = ''
try {
  clmOutput = execFileSync(
    'powershell',
    ['-NoProfile', '-NonInteractive', '-File', scriptPath],
    { input: blob.toString('base64'), encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] }
  )
} catch (error) {
  clmFailed = true
  clmOutput = String(error.stderr || error.message)
}
console.log(`[powershell+CLM] Add-Type/Unprotect failed as expected: ${clmFailed}`)
console.log(`[powershell+CLM] output (truncated): ${clmOutput.slice(0, 400).replace(/\s+/g, ' ')}`)

const pass = ok && refused === null && clmFailed
console.log(`\nRESULT dpapi: ${pass ? 'PASS' : 'FAIL'} (native round-trip=${ok}, CLM-blocks-PowerShell=${clmFailed})`)
process.exit(pass ? 0 : 1)
