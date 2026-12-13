#!/usr/bin/env node
// EchoCall Crew runner: gives the bots of one Crew workspace a computer.
// It dials out to Crew Cloud, fetches jobs and runs them in its working folder.
// Copyright 2026 EchoCall. Licensed under the Apache License, Version 2.0.

import { spawn, spawnSync } from 'node:child_process'
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto'
import { existsSync } from 'node:fs'
import { chmod, chown, mkdir, readFile, realpath, rename, rm, stat, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'

const VERSION = '0.5.0'
const MAX_READ = 400_000
const CHUNK = 32_000
// Programs a command leaves in the background may keep its output open after it ended: they get this long.
const LINGER_MS = 2_000
// While a command runs, the runner asks this often whether Crew Cloud still waits for it.
const OPEN_CHECK_MS = 5_000

// Updates: Crew Cloud names the newest runner; a newer one is taken only with a valid signature
// of this key (minisign, the key that also signs the EchoCall Crew app's updates).
const UPDATE_KEY = 'RWSPZ0AOUcq/6kS6QPa+1FuXS9bzhgaTF8wTz1fMRNHvHRNtPGBLcrLN'
const UPDATE_MAX_BYTES = 2_000_000
const UPDATE_TRIES = 3
const UPDATE_RETRY_MS = 6 * 60 * 60_000
const UPDATE_OK_AFTER_MS = 2 * 60_000

function arg(name) {
    const i = process.argv.indexOf(`--${name}`)
    return i > 0 ? process.argv[i + 1] : undefined
}

const url = (arg('url') ?? process.env.CREW_URL ?? '').replace(/\/+$/, '')
const token = arg('token') ?? process.env.CREW_RUNNER_TOKEN ?? ''
const inDocker = process.env.CREW_IN_DOCKER === '1' || existsSync('/.dockerenv')
const workdir = path.resolve(arg('workdir') ?? process.env.CREW_WORKDIR ?? (inDocker ? '/work' : 'crew-work'))
const runAs = process.env.CREW_RUN_AS ?? ''
const autoUpdate = process.env.CREW_RUNNER_AUTO_UPDATE !== '0' && !process.argv.includes('--no-auto-update')
// Root's own folder in the container, outside /work, where commands could write.
const updateDir = path.resolve(process.env.CREW_UPDATE_DIR ?? (inDocker ? '/var/lib/crew-runner' : path.join(os.homedir(), '.echocall-crew-runner')))
// Set by the runner that started this one as its update.
const handedOff = globalThis.__crewRunner?.handedTo === VERSION

if (!url || !/^crr_[A-Za-z0-9_-]{43}$/.test(token)) {
    console.error('Usage: node runner.mjs --url <Crew Cloud URL> --token <crr_... token from the app> [--workdir <folder>] [--no-auto-update]')
    process.exit(2)
}
// Commands never see the token.
delete process.env.CREW_RUNNER_TOKEN

/** The user commands run as inside the container, so they cannot read the runner's own environment. */
function account() {
    if (!runAs || process.platform === 'win32') return {}
    const id = spawnSync('id', ['-u', runAs], { encoding: 'utf8' })
    const gid = spawnSync('id', ['-g', runAs], { encoding: 'utf8' })
    if (id.status !== 0 || gid.status !== 0) {
        console.error(`User ${runAs} does not exist.`)
        process.exit(2)
    }
    return { uid: Number(id.stdout.trim()), gid: Number(gid.stdout.trim()) }
}
const user = account()

/**
 * On Windows the first `bash` on the PATH is often the WSL launcher (WindowsApps or System32):
 * without WSL it waits for an install and every command hangs. Git Bash is the one meant,
 * started by its full path so the PATH cannot pick the launcher again.
 */
const WSL_LAUNCHER = /\\(WindowsApps|System32|SysWOW64|Sysnative)\\bash\.exe$/i
function windowsBash() {
    const found = spawnSync('where', ['bash'], { encoding: 'utf8', windowsHide: true })
    const candidates = found.status === 0 ? found.stdout.split(/\r?\n/).map((p) => p.trim()).filter(Boolean) : []
    for (const base of [process.env.ProgramFiles, process.env['ProgramFiles(x86)'], process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Programs')]) {
        if (base) candidates.push(path.join(base, 'Git', 'bin', 'bash.exe'))
    }
    return candidates.find((p) => !WSL_LAUNCHER.test(p) && existsSync(p))
}

function shell() {
    if (process.env.CREW_SHELL) return [process.env.CREW_SHELL, ['-lc']]
    if (process.platform === 'win32') {
        const bash = windowsBash()
        return bash ? [bash, ['-lc']] : ['cmd.exe', ['/d', '/s', '/c']]
    }
    return [existsSync('/bin/bash') ? '/bin/bash' : '/bin/sh', ['-lc']]
}
const [sh, shArgs] = shell()

const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json', 'user-agent': `crew-runner/${VERSION}` }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

async function post(p, body) {
    for (let i = 0; i < 5; i++) {
        try {
            const res = await fetch(url + p, { method: 'POST', headers, body: JSON.stringify(body), signal: AbortSignal.timeout(30_000) })
            if (res.status === 401) await fatal()
            return res
        } catch {
            await sleep(500 * 2 ** i)
        }
    }
    return null
}

function fatal() {
    console.error('Crew Cloud refuses this token. The computer was removed or got a new token; start the runner with the new one.')
    // Nobody waits for the commands or the browser of a computer that is gone.
    stopAll()
    // In a container with a restart policy, exiting would start the runner again and again.
    // It stays idle instead and contacts nobody until the container is replaced or removed.
    if (inDocker) {
        setInterval(() => {}, 2 ** 30)
        return new Promise(() => {})
    }
    process.exit(3)
}

/* ---------- updates ---------- */

/** a > b for versions like 1.2.3. */
function newer(a, b) {
    const pa = String(a).split('.').map(Number)
    const pb = String(b).split('.').map(Number)
    if (pa.length !== 3 || pb.length !== 3 || [...pa, ...pb].some((n) => !Number.isInteger(n) || n < 0)) return false
    for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i] > pb[i]
    return false
}

/**
 * Checks a runner file against its signature (a minisign signature file in base64, as `tauri signer sign`
 * writes it) and UPDATE_KEY; the signed comment must name runner.mjs. Returns the file's version or throws.
 */
function verifiedVersion(bytes, sigText) {
    const pub = Buffer.from(UPDATE_KEY, 'base64')
    const lines = Buffer.from(String(sigText).trim(), 'base64').toString('utf8').split('\n')
    const sig = Buffer.from(lines[1]?.trim() ?? '', 'base64')
    const trusted = (lines[2] ?? '').replace(/\r$/, '')
    const global = Buffer.from(lines[3]?.trim() ?? '', 'base64')
    if (pub.length !== 42 || sig.length !== 74 || global.length !== 64 || !trusted.startsWith('trusted comment: ')) throw new Error('the signature is malformed')
    if (!sig.subarray(2, 10).equals(pub.subarray(2, 10))) throw new Error('it is signed with another key')
    const alg = sig.subarray(0, 2).toString('latin1')
    if (alg !== 'ED' && alg !== 'Ed') throw new Error('the signature uses an unknown algorithm')
    const key = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), pub.subarray(10)]), format: 'der', type: 'spki' })
    const message = alg === 'ED' ? createHash('blake2b512').update(bytes).digest() : bytes
    if (!verifySignature(null, message, key, sig.subarray(10))) throw new Error('the signature does not match the file')
    const comment = trusted.slice('trusted comment: '.length)
    if (!verifySignature(null, Buffer.concat([sig.subarray(10), Buffer.from(comment, 'utf8')]), key, global)) throw new Error('the signed comment does not match')
    if (!/(^|\s)file:runner\.mjs(\s|$)/.test(comment)) throw new Error('the signature is not for runner.mjs')
    const version = /^const VERSION = '(\d+\.\d+\.\d+)'$/m.exec(bytes.toString('utf8'))?.[1]
    if (!version) throw new Error('the file names no version')
    return version
}

/** What is known about the stored update: its version, starts without reaching "ok", and when it last failed. */
async function readState() {
    try {
        const s = JSON.parse(await readFile(path.join(updateDir, 'state.json'), 'utf8'))
        return { version: String(s.version ?? ''), tries: Number(s.tries) || 0, ok: s.ok === true, failedAt: Number(s.failedAt) || 0 }
    } catch {
        return { version: '', tries: 0, ok: false, failedAt: 0 }
    }
}

async function writeState(state) {
    const tmp = path.join(updateDir, `.state.${process.pid}`)
    await writeFile(tmp, JSON.stringify(state), { mode: 0o600 })
    await rename(tmp, path.join(updateDir, 'state.json'))
}

async function clearStore() {
    for (const f of ['runner.mjs', 'runner.mjs.sig', 'state.json']) await rm(path.join(updateDir, f), { force: true }).catch(() => {})
}

async function store(bytes, sig, version) {
    await mkdir(updateDir, { recursive: true, mode: 0o700 })
    if (process.platform !== 'win32') await chmod(updateDir, 0o700)
    for (const [name, data] of [['runner.mjs', bytes], ['runner.mjs.sig', sig]]) {
        const tmp = path.join(updateDir, `.${name}.${process.pid}`)
        await writeFile(tmp, data, { mode: 0o600 })
        await rename(tmp, path.join(updateDir, name))
    }
    await writeState({ version, tries: 0, ok: false, failedAt: 0 })
}

/** The stored update, if it is valid, newer than this runner and not failing to start. */
async function storedUpdate() {
    if (!autoUpdate || handedOff) return null
    let bytes, sig
    try {
        bytes = await readFile(path.join(updateDir, 'runner.mjs'))
        sig = await readFile(path.join(updateDir, 'runner.mjs.sig'), 'utf8')
    } catch {
        return null
    }
    let version
    try {
        version = verifiedVersion(bytes, sig)
    } catch (e) {
        console.warn(`The stored runner update is not used and is removed: ${e.message}.`)
        await clearStore()
        return null
    }
    // This runner is newer itself, e.g. after the app or the image brought a new one.
    if (!newer(version, VERSION)) {
        await clearStore()
        return null
    }
    const state = await readState()
    const same = state.version === version
    if (same && state.failedAt && Date.now() - state.failedAt < UPDATE_RETRY_MS) {
        console.warn(`Runner ${version} did not start properly before; staying on ${VERSION} for now.`)
        return null
    }
    if (same && !state.ok && state.tries >= UPDATE_TRIES) {
        await writeState({ version, tries: 0, ok: false, failedAt: Date.now() }).catch(() => {})
        console.warn(`Runner ${version} stopped ${UPDATE_TRIES} times before it was running; staying on ${VERSION} for now.`)
        return null
    }
    return { bytes, version }
}

async function download(file) {
    const res = await fetch(`${url}/runner-setup/${file}`, { signal: AbortSignal.timeout(60_000) })
    if (!res.ok || !res.body) throw new Error(`${file}: HTTP ${res.status}`)
    if (Number(res.headers.get('content-length') ?? 0) > UPDATE_MAX_BYTES) throw new Error(`${file} is too large`)
    const chunks = []
    let size = 0
    for await (const chunk of res.body) {
        size += chunk.length
        if (size > UPDATE_MAX_BYTES) throw new Error(`${file} is too large`)
        chunks.push(chunk)
    }
    return Buffer.concat(chunks)
}

const update = { ready: null, busy: false, tried: '', triedAt: 0 }

/** Crew Cloud names its newest runner with every answer; a newer one is fetched, checked and stored. */
function noticeLatest(latest) {
    if (!autoUpdate || !latest || update.busy || !newer(latest, VERSION)) return
    if (update.ready && !newer(latest, update.ready.version)) return
    if (latest === update.tried && Date.now() - update.triedAt < UPDATE_RETRY_MS) return
    update.busy = true
    update.tried = latest
    update.triedAt = Date.now()
    fetchUpdate(latest)
        .then((ready) => (update.ready = ready), (e) => console.warn(`Runner ${latest} is not used: ${e.message}.`))
        .finally(() => (update.busy = false))
}

async function fetchUpdate(latest) {
    const failedRecently = (state, version) => state.version === version && state.failedAt && Date.now() - state.failedAt < UPDATE_RETRY_MS
    if (failedRecently(await readState(), latest)) throw new Error('it did not start properly before; trying again later')
    const [bytes, sig] = await Promise.all([download('runner.mjs'), download('runner.mjs.sig')])
    const version = verifiedVersion(bytes, sig.toString('utf8'))
    if (!newer(version, VERSION)) throw new Error(`the file is ${version}, not newer than ${VERSION}`)
    if (failedRecently(await readState(), version)) throw new Error('it did not start properly before; trying again later')
    await store(bytes, sig, version)
    console.log(`Runner ${version} is ready; this computer switches to it once no job runs and the browser is closed.`)
    return { bytes, version }
}

/* ---------- stopping ---------- */

/** The commands running now, by job id: `{ child, since, ended, group }`. */
const running = new Map()

/** Ends a process with everything it started: its process group, on Windows its process tree. */
function stopTree(child) {
    if (!child?.pid) return
    try {
        if (process.platform === 'win32') spawnSync('taskkill', ['/pid', String(child.pid), '/t', '/f'], { windowsHide: true })
        else process.kill(-child.pid, 'SIGKILL')
    } catch {}
}

/*
 * Git Bash on Windows: a program started behind its fork has a Windows parent that is already gone, so the
 * process tree of the shell does not reach it. Git Bash keeps it in the shell's own process group, though.
 * The group is looked up while the shell runs; every member is then ended with its Windows tree.
 */
const gitBash = process.platform === 'win32' && /bash\.exe$/i.test(sh)
const GROUP_LOOKUP_MS = 1_000
const MSYS_TABLE = "ps | awk 'NR > 1 { o = ($1 ~ /^[0-9]+$/) ? 0 : 1; print $(3+o), $(4+o) }'"

/** Runs a program and gives its output, at most after 15 s; never throws. */
function output(file, args) {
    return new Promise((resolve) => {
        let out = ''
        let child
        try {
            child = spawn(file, args, { stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true })
        } catch {
            return resolve('')
        }
        const timer = setTimeout(() => child.kill(), 15_000)
        child.stdout.setEncoding('utf8')
        child.stdout.on('data', (d) => (out += d))
        child.on('error', () => resolve(''))
        child.on('close', () => {
            clearTimeout(timer)
            resolve(out)
        })
    })
}
const outputSync = (file, args) => spawnSync(file, args, { encoding: 'utf8', windowsHide: true, timeout: 15_000 }).stdout ?? ''
const numbers = (text) => text.split(/\s+/).filter((s) => /^\d+$/.test(s))
const childrenScript = (pid) => ['-NoProfile', '-NonInteractive', '-Command', `(Get-CimInstance Win32_Process -Filter 'ParentProcessId=${Number(pid)}').ProcessId`]
/** Pairs of Git Bash process group and Windows process number. */
const msysTable = (text) => text.split('\n').map((l) => l.trim().split(' ')).filter((p) => p.length === 2 && /^\d+$/.test(p[0]) && /^\d+$/.test(p[1])).map(([group, winpid]) => ({ group, winpid }))
/** Git's bash.exe starts the real shell as its child: the group of whichever of the two Git Bash knows. */
const groupIn = (table, pid, children) => {
    const own = new Set([String(pid), ...children])
    return table.find((p) => own.has(p.winpid))?.group ?? null
}

async function gitBashGroup(pid) {
    const [children, table] = await Promise.all([output('powershell.exe', childrenScript(pid)), output(sh, ['-c', MSYS_TABLE])])
    return groupIn(msysTable(table), pid, numbers(children))
}

function stopGitBashGroup(group) {
    const members = msysTable(outputSync(sh, ['-c', MSYS_TABLE])).filter((p) => p.group === group).map((p) => p.winpid)
    if (members.length) spawnSync('taskkill', ['/f', '/t', ...members.flatMap((w) => ['/pid', w])], { windowsHide: true, timeout: 15_000 })
}

/** Ends a command with everything it started, also once its shell has ended and only programs it left are running. */
function stopCommand(cmd) {
    if (process.platform !== 'win32') return stopTree(cmd.child)
    if (gitBash) {
        if (!cmd.group && !cmd.ended) cmd.group = groupIn(msysTable(outputSync(sh, ['-c', MSYS_TABLE])), cmd.child.pid, numbers(outputSync('powershell.exe', childrenScript(cmd.child.pid))))
        if (cmd.group) stopGitBashGroup(cmd.group)
    }
    if (cmd.ended) stopLeftoversWindows(cmd.child.pid, cmd.since)
    else stopTree(cmd.child)
}

/**
 * On Windows a tree cannot be walked from a shell that has ended: what it left running is found by its parent,
 * and only if it started after the command did (a process number may be in use again).
 */
function stopLeftoversWindows(pid, since) {
    const seconds = Math.ceil((Date.now() - since) / 1000) + 2
    const script = `Get-CimInstance Win32_Process -Filter 'ParentProcessId=${Number(pid)}' | Where-Object { $_.CreationDate -ge (Get-Date).AddSeconds(-${seconds}) } | ForEach-Object { taskkill /pid $_.ProcessId /t /f | Out-Null }`
    try {
        spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, timeout: 20_000 })
    } catch {}
}

/** Stops every running command and the browser: nothing the bots started outlives the runner. */
function stopAll() {
    for (const cmd of running.values()) stopCommand(cmd)
    running.clear()
    closeBrowser()
}

// SIGHUP: the terminal of a runner without Docker was closed (on Windows the console window).
const SIGNALS = ['SIGTERM', 'SIGINT', 'SIGHUP', ...(process.platform === 'win32' ? ['SIGBREAK'] : [])]

function onSignal() {
    stopAll()
    process.exit(0)
}

function listen(on) {
    for (const s of SIGNALS) process[on ? 'on' : 'off'](s, onSignal)
    // Also when the runner ends some other way (an error, a version that exits).
    process[on ? 'on' : 'off']('exit', stopAll)
}

/**
 * Starts the checked update in this process: it reads the same arguments and the key, which goes back into the
 * environment for it (the new runner removes it again before any command runs). If it does not start, this one goes on.
 */
async function handOff(next) {
    const state = await readState()
    const tries = state.version === next.version && !state.ok ? state.tries + 1 : 1
    try {
        // Counted before the start, so a version that takes the process down is not started forever.
        await writeState({ version: next.version, tries, ok: false, failedAt: 0 })
    } catch (e) {
        console.warn(`Runner ${next.version} is not used: ${updateDir} cannot be written (${e.message}).`)
        return false
    }
    console.log(`Switching from runner ${VERSION} to ${next.version}.`)
    listen(false)
    process.env.CREW_RUNNER_TOKEN = token
    globalThis.__crewRunner = { handedTo: next.version }
    try {
        await import(`data:text/javascript;base64,${next.bytes.toString('base64')}`)
        return true
    } catch (e) {
        delete process.env.CREW_RUNNER_TOKEN
        globalThis.__crewRunner = undefined
        listen(true)
        await writeState({ version: next.version, tries: 0, ok: false, failedAt: Date.now() }).catch(() => {})
        console.error(`Runner ${next.version} did not start (${String(e?.message ?? e).slice(0, 300)}); staying on ${VERSION}.`)
        return false
    }
}

/** A runner started as an update that has kept running counts as good: a later start is not counted against it. */
async function markRunning() {
    const state = await readState()
    if (state.version === VERSION) await writeState({ version: VERSION, tries: 0, ok: true, failedAt: 0 }).catch(() => {})
}

/** A path inside the working folder; anything that leaves it (also through links) is refused. */
async function inside(p) {
    const target = path.resolve(workdir, p)
    const rel = path.relative(workdir, target)
    if (rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) throw new Error(`${p} is outside the working folder`)
    let probe = target
    while (!existsSync(probe)) probe = path.dirname(probe)
    const real = await realpath(probe)
    const realRoot = await realpath(workdir)
    const relReal = path.relative(realRoot, real)
    if (relReal === '..' || relReal.startsWith(`..${path.sep}`) || path.isAbsolute(relReal)) throw new Error(`${p} leads outside the working folder`)
    return target
}

async function owned(p) {
    if (user.uid !== undefined) await chown(p, user.uid, user.gid).catch(() => {})
}

async function mkdirs(dir) {
    const parts = path.relative(workdir, dir).split(path.sep).filter(Boolean)
    let cur = workdir
    for (const part of parts) {
        cur = path.join(cur, part)
        if (!existsSync(cur)) {
            await mkdir(cur)
            await owned(cur)
        }
    }
}

const VAULT_NAME = /^[A-Z][A-Z0-9_]{1,63}$/
const RESERVED = new Set(['PATH', 'HOME', 'USER', 'LOGNAME', 'SHELL', 'PWD', 'OLDPWD', 'LANG', 'TERM', 'CI', 'TMPDIR', 'HOSTNAME', 'NODE_OPTIONS', 'NPM_CONFIG_PREFIX', 'LD_PRELOAD', 'LD_LIBRARY_PATH', 'BASH_ENV', 'ENV', 'IFS', 'PS4', 'PROMPT_COMMAND'])

function exec(job) {
    return new Promise(async (resolve) => {
        let cwd
        try {
            cwd = await inside(job.cwd || '.')
            if (!(await stat(cwd)).isDirectory()) throw new Error(`${job.cwd} is not a folder`)
        } catch (e) {
            return resolve({ error: e.message })
        }
        const env = { ...process.env, HOME: inDocker ? workdir : process.env.HOME, CI: '1', TERM: 'dumb' }
        // Vault entries for this one command. Crew Cloud checks the names; the runner checks again
        // so that no entry can replace a variable the shell or the runner itself relies on.
        for (const [name, value] of Object.entries(job.env ?? {})) {
            if (!VAULT_NAME.test(name) || RESERVED.has(name) || name.startsWith('CREW_') || typeof value !== 'string' || value.includes(String.fromCharCode(0))) {
                return resolve({ error: `vault entry ${String(name).slice(0, 64)} was refused by the runner` })
            }
            env[name] = value
        }
        // No input: a command that asks something gets an end of input at once instead of waiting until its time is up.
        const child = spawn(sh, [...shArgs, job.command], { cwd, env, ...user, stdio: ['ignore', 'pipe', 'pipe'], detached: process.platform !== 'win32', windowsHide: true })
        const cmd = { child, since: Date.now(), ended: false, group: null }
        running.set(job.id, cmd)
        // A command still running after a second may be one that is stopped later: its group is known by then.
        const lookup = gitBash ? setTimeout(() => void gitBashGroup(child.pid).then((g) => (cmd.group ??= cmd.ended ? null : g)), GROUP_LOOKUP_MS) : null
        let buffer = { out: '', err: '' }
        let sending = Promise.resolve()
        const flush = () => {
            for (const stream of ['out', 'err']) {
                const data = buffer[stream]
                if (!data) continue
                buffer[stream] = ''
                for (let i = 0; i < data.length; i += CHUNK) {
                    const part = data.slice(i, i + CHUNK)
                    sending = sending.then(() => post(`/runner/jobs/${job.id}/output`, { stream, data: part }))
                }
            }
        }
        const tick = setInterval(flush, 300)
        // Decoded as text per stream, so a character split across two reads stays whole.
        child.stdout.setEncoding('utf8')
        child.stderr.setEncoding('utf8')
        child.stdout.on('data', (d) => (buffer.out += d))
        child.stderr.on('data', (d) => (buffer.err += d))
        let why = ''
        let exitCode = null
        let linger = null
        const stop = (reason) => {
            why ||= reason
            stopCommand(cmd)
        }
        const timer = setTimeout(() => stop('timeout'), job.timeoutSec * 1000)
        // Crew Cloud stops waiting when the job ran out of time there, the computer was removed or Crew Cloud restarted:
        // then the command ends here too instead of running on for nobody.
        let checking = false
        const watch = setInterval(async () => {
            if (checking) return
            checking = true
            try {
                const res = await fetch(`${url}/runner/jobs/${encodeURIComponent(job.id)}`, { headers, signal: AbortSignal.timeout(10_000) })
                const state = res.ok ? await res.json().catch(() => null) : null
                if (state?.open === false) stop('gone')
            } catch {
            } finally {
                checking = false
            }
        }, OPEN_CHECK_MS)
        const finish = (result) => {
            clearTimeout(timer)
            clearTimeout(lookup)
            clearTimeout(linger)
            clearInterval(tick)
            clearInterval(watch)
            running.delete(job.id)
            resolve(result)
        }
        child.on('error', (e) => finish({ error: e.message }))
        child.on('exit', (code, signal) => {
            exitCode = code ?? (signal ? 128 : 1)
            cmd.ended = true
            // Programs left in the background that still hold the output open would keep the job open until its time is up.
            linger = setTimeout(() => stop('leftovers'), LINGER_MS)
        })
        child.on('close', async () => {
            if (why === 'leftovers') buffer.err += '\n[Programs this command left running in the background kept its output open and were stopped. Start a program that should keep running like this: nohup <command> > <file>.log 2>&1 &]\n'
            flush()
            await sending
            const code = exitCode ?? 1
            if (why === 'timeout') finish({ exitCode: 124, error: `stopped after ${job.timeoutSec} s` })
            else if (why === 'gone') finish({ exitCode: code, error: 'Crew Cloud no longer waits for this command, so it was stopped.' })
            else finish({ exitCode: code })
        })
    })
}

/* ---------- the bots' browser ---------- */

// A Chromium without a window, driven over the DevTools protocol through a pipe: no port is opened that
// another program on this machine could use, and the browser ends by itself when the runner ends, however
// it ends. It keeps its profile in the working folder, so a login a person does for the bot stays for the bot.
const VIEW = { width: 1280, height: 800 }
const BROWSER_IDLE_MS = 15 * 60_000
const KEYS = {
    Enter: [13, '\r'], Tab: [9, ''], Escape: [27, ''], Backspace: [8, ''], Delete: [46, ''], Space: [32, ' '],
    ArrowUp: [38, ''], ArrowDown: [40, ''], ArrowLeft: [37, ''], ArrowRight: [39, ''], PageUp: [33, ''], PageDown: [34, ''], Home: [36, ''], End: [35, ''],
}

function findBrowser() {
    if (process.env.CREW_BROWSER) return existsSync(process.env.CREW_BROWSER) ? process.env.CREW_BROWSER : undefined
    const list = []
    if (process.platform === 'win32') {
        for (const base of [process.env.ProgramFiles, process.env['ProgramFiles(x86)'], process.env.LOCALAPPDATA]) {
            if (base) list.push(path.join(base, 'Google', 'Chrome', 'Application', 'chrome.exe'), path.join(base, 'Microsoft', 'Edge', 'Application', 'msedge.exe'), path.join(base, 'Chromium', 'Application', 'chrome.exe'))
        }
    } else if (process.platform === 'darwin') {
        list.push('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/Applications/Chromium.app/Contents/MacOS/Chromium', '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge')
    } else {
        for (const name of ['chromium', 'chromium-browser', 'google-chrome', 'google-chrome-stable', 'microsoft-edge']) {
            const found = spawnSync('which', [name], { encoding: 'utf8' })
            if (found.status === 0 && found.stdout.trim()) list.push(found.stdout.trim())
        }
    }
    return list.find((p) => existsSync(p))
}

let browser = null
let starting = null

function closeBrowser() {
    const b = browser
    browser = null
    if (!b) return
    clearTimeout(b.idle)
    try { b.pipe.end() } catch {}
    stopTree(b.child)
}

async function startBrowser() {
    const exe = findBrowser()
    if (!exe) throw new Error(inDocker ? 'This computer has no browser yet. Set it up again in the app (Rechner) to get one.' : 'No Chrome, Edge or Chromium found on this computer. Install one, or point CREW_BROWSER at it.')
    const profile = path.join(workdir, '.crew-browser')
    await mkdirs(profile)
    // Left by runners before 0.5.0, which opened a port.
    await rm(path.join(profile, 'DevToolsActivePort'), { force: true })
    const args = ['--headless=new', '--remote-debugging-pipe', `--user-data-dir=${profile}`,
        '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--disable-dev-shm-usage', '--hide-scrollbars', '--mute-audio',
        `--window-size=${VIEW.width},${VIEW.height}`, 'about:blank']
    // In Docker the container is the sandbox; Chromium's own needs rights a container does not give.
    if (inDocker) args.unshift('--no-sandbox')
    const env = { ...process.env, HOME: inDocker ? workdir : process.env.HOME }
    // The browser reads the protocol on its file 3 and answers on file 4.
    const child = spawn(exe, args, { ...user, env, stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'], windowsHide: true, detached: process.platform !== 'win32' })
    const pipe = child.stdio[3]
    const answers = child.stdio[4]
    let seq = 0
    let session = null
    let closed = false
    const pending = new Map()
    const listeners = new Map()
    const gone = (why) => {
        if (closed) return
        closed = true
        for (const { reject } of pending.values()) reject(new Error(why))
        pending.clear()
        if (browser?.child === child) closeBrowser()
    }
    child.on('error', () => gone('The browser could not be started.'))
    child.on('exit', () => gone('The browser closed.'))
    pipe.on('error', () => {})
    answers.on('error', () => {})
    answers.on('close', () => gone('The browser closed.'))
    let rest = ''
    answers.setEncoding('utf8')
    answers.on('data', (d) => {
        rest += d
        for (let i = rest.indexOf('\0'); i >= 0; i = rest.indexOf('\0')) {
            const line = rest.slice(0, i)
            rest = rest.slice(i + 1)
            let msg
            try {
                msg = JSON.parse(line)
            } catch {
                continue
            }
            if (msg.id && pending.has(msg.id)) {
                const { resolve, reject } = pending.get(msg.id)
                pending.delete(msg.id)
                if (msg.error) reject(new Error(msg.error.message))
                else resolve(msg.result ?? {})
            } else if (msg.method === 'Target.detachedFromTarget' && session && msg.params?.sessionId === session) {
                // The page itself went away (it crashed or was closed): the next step starts a new browser.
                gone('The page in the browser closed.')
            } else if (msg.method && session && msg.sessionId === session) {
                for (const fn of listeners.get(msg.method) ?? []) fn(msg.params ?? {})
            }
        }
    })
    /** A step for the browser itself, or with `to` for the page. */
    const call = (method, params = {}, to = null) => new Promise((resolve, reject) => {
        if (closed) return reject(new Error('The browser closed.'))
        const id = ++seq
        pending.set(id, { resolve, reject })
        pipe.write(`${JSON.stringify({ id, method, params, ...(to ? { sessionId: to } : {}) })}\0`)
        setTimeout(() => {
            if (pending.delete(id)) reject(new Error(`${method} took too long`))
        }, 30_000)
    })
    try {
        const { targetInfos = [] } = await call('Target.getTargets')
        const targetId = targetInfos.find((t) => t.type === 'page')?.targetId ?? (await call('Target.createTarget', { url: 'about:blank' })).targetId
        session = (await call('Target.attachToTarget', { targetId, flatten: true })).sessionId
    } catch (e) {
        stopTree(child)
        throw new Error(closed ? 'The browser stopped right after it started.' : `The browser did not start: ${e.message}`)
    }
    const send = (method, params = {}) => call(method, params, session)
    const on = (method, fn) => listeners.set(method, [...(listeners.get(method) ?? []), fn])
    const b = { child, pipe, call, send, on, loading: false, loaded: [], idle: null, main: null }
    // Only the page itself loads, not its iframes. A page that changes its address by script
    // (history.pushState, as most web apps do) starts and stops loading without a load event, so
    // the stop ends the wait as well; otherwise every later step would wait the full ten seconds.
    const done = () => {
        b.loading = false
        for (const fn of b.loaded.splice(0)) fn()
    }
    on('Page.frameStartedLoading', (p) => {
        if (!b.main || p.frameId === b.main) b.loading = true
    })
    on('Page.frameStoppedLoading', (p) => {
        if (p.frameId === b.main) done()
    })
    on('Page.loadEventFired', done)
    // A dialog would freeze the page: notices are closed, questions answered with no.
    on('Page.javascriptDialogOpening', (d) => void send('Page.handleJavaScriptDialog', { accept: d.type === 'alert' || d.type === 'beforeunload' }).catch(() => {}))
    await send('Page.enable')
    b.main = (await send('Page.getFrameTree')).frameTree?.frame?.id ?? null
    await send('Emulation.setDeviceMetricsOverride', { ...VIEW, deviceScaleFactor: 1, mobile: false })
    // New tabs and windows would be out of sight: they open in this one.
    await send('Page.addScriptToEvaluateOnNewDocument', {
        source: "window.open = function (u) { if (u) location.href = u; return window }; document.addEventListener('click', function (e) { var a = e.target && e.target.closest && e.target.closest('a[target]'); if (a) a.removeAttribute('target') }, true)",
    })
    return b
}

async function openBrowser() {
    if (browser) return browser
    if (!starting) starting = startBrowser().finally(() => (starting = null))
    browser = await starting
    return browser
}

const LANGS = { de: 'de-DE,de;q=0.9,en;q=0.8', en: 'en-US,en;q=0.9' }

/** Pages answer in the bot's language: a container's Chromium would otherwise always say en-US. */
async function language(b, lang) {
    if (!Object.hasOwn(LANGS, lang) || b.lang === lang) return
    b.userAgent ??= (await b.call('Browser.getVersion')).userAgent
    await b.send('Emulation.setUserAgentOverride', { userAgent: b.userAgent, acceptLanguage: LANGS[lang] })
    b.lang = lang
}

/** Waits for a page load the last step started, briefly. */
async function settle(b, ms) {
    await sleep(ms)
    if (!b.loading) return
    await Promise.race([new Promise((r) => b.loaded.push(r)), sleep(10_000)])
    await sleep(300)
}

async function browse(job) {
    const b = await openBrowser()
    clearTimeout(b.idle)
    b.idle = setTimeout(closeBrowser, BROWSER_IDLE_MS)
    const { send } = b
    if (job.lang) await language(b, job.lang)
    let text
    const x = Math.max(0, Math.min(VIEW.width - 1, Number(job.x) || 0))
    const y = Math.max(0, Math.min(VIEW.height - 1, Number(job.y) || 0))
    if (job.action === 'open') {
        let u = String(job.url ?? '').trim()
        if (!/^[a-z][a-z0-9+.-]*:/i.test(u)) u = `https://${u}`
        if (!/^https?:\/\//i.test(u)) throw new Error('The browser opens http and https addresses only.')
        b.loading = true
        const r = await send('Page.navigate', { url: u })
        if (r.errorText) {
            b.loading = false
            throw new Error(`${u} did not open: ${r.errorText}`)
        }
        await settle(b, 200)
    } else if (job.action === 'click') {
        await send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y })
        await send('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 })
        await send('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1 })
        await settle(b, 600)
    } else if (job.action === 'type') {
        await send('Input.insertText', { text: String(job.text ?? '') })
        await settle(b, 300)
    } else if (job.action === 'key') {
        const key = KEYS[job.key] ? job.key : null
        if (!key) throw new Error(`Unknown key ${String(job.key).slice(0, 20)}`)
        const [code, txt] = KEYS[key]
        const base = { key: key === 'Space' ? ' ' : key, code: key === 'Space' ? 'Space' : key, windowsVirtualKeyCode: code, nativeVirtualKeyCode: code }
        await send('Input.dispatchKeyEvent', { type: 'keyDown', ...base, ...(txt ? { text: txt, unmodifiedText: txt } : {}) })
        await send('Input.dispatchKeyEvent', { type: 'keyUp', ...base })
        await settle(b, 600)
    } else if (job.action === 'scroll') {
        await send('Input.dispatchMouseEvent', { type: 'mouseWheel', x: VIEW.width / 2, y: VIEW.height / 2, deltaX: 0, deltaY: Math.max(-5000, Math.min(5000, Number(job.dy) || 600)) })
        await settle(b, 400)
    } else if (job.action === 'back') {
        const h = await send('Page.getNavigationHistory')
        if (h.currentIndex > 0) {
            b.loading = true
            await send('Page.navigateToHistoryEntry', { entryId: h.entries[h.currentIndex - 1].id })
            await settle(b, 300)
        }
    } else if (job.action === 'read') {
        const r = await send('Runtime.evaluate', { expression: 'document.body ? document.body.innerText : ""', returnByValue: true })
        text = String(r.result?.value ?? '').slice(0, 100_000)
    } else if (job.action !== 'look') {
        throw new Error(`Unknown browser action ${String(job.action).slice(0, 20)}`)
    }
    // Crew Cloud takes up to 1 MB per answer: a very busy page comes back coarser.
    let shot = await send('Page.captureScreenshot', { format: 'jpeg', quality: 60 })
    if (shot.data.length > 700_000) shot = await send('Page.captureScreenshot', { format: 'jpeg', quality: 30 })
    const where = await send('Runtime.evaluate', { expression: 'JSON.stringify({ url: location.href, title: document.title })', returnByValue: true })
    const page = JSON.parse(String(where.result?.value ?? '{}'))
    return { content: JSON.stringify({ url: String(page.url ?? ''), title: String(page.title ?? '').slice(0, 300), ...(text === undefined ? {} : { text }) }), image: shot.data }
}

async function handle(job) {
    let result
    try {
        if (job.type === 'browser') {
            result = await browse(job)
        } else if (job.type === 'exec') {
            console.log(`$ ${job.command}`)
            result = await exec(job)
        } else if (job.type === 'read') {
            const file = await inside(job.path)
            const info = await stat(file)
            if (info.size > MAX_READ) throw new Error(`${job.path} is larger than ${MAX_READ} bytes; read parts of it with a command`)
            result = { content: await readFile(file, 'utf8') }
        } else if (job.type === 'write') {
            const file = await inside(job.path)
            await mkdirs(path.dirname(file))
            await writeFile(file, job.content, 'utf8')
            await owned(file)
            result = { exitCode: 0 }
        } else {
            result = { error: `unknown job ${job.type}` }
        }
    } catch (e) {
        result = { error: String(e.message ?? e).slice(0, 2000) }
    }
    await post(`/runner/jobs/${job.id}/done`, result)
}

async function main() {
    await mkdir(workdir, { recursive: true })
    const info = { version: VERSION, os: process.platform, arch: process.arch, hostname: os.hostname().slice(0, 120), cpus: os.cpus().length, memoryGb: Math.round(os.totalmem() / 2 ** 30), docker: inDocker }
    for (let i = 0; ; i++) {
        const res = await post('/runner/hello', info)
        if (res?.ok) {
            const me = await res.json()
            console.log(`Connected as "${me.name}" to ${url}. Working folder: ${workdir}. Shell: ${sh}`)
            break
        }
        console.error(`Crew Cloud not reachable at ${url}, trying again.`)
        await sleep(Math.min(30_000, 1000 * 2 ** i))
    }
    if (!inDocker) console.warn('Running without Docker: the bots work directly on this machine, in the working folder. Use Docker for a sealed computer.')
    if (handedOff) setTimeout(() => void markRunning(), UPDATE_OK_AFTER_MS).unref()

    let failures = 0
    let running = 0
    for (;;) {
        // An update takes over only between jobs and with the browser closed (it closes itself when idle):
        // no job is cut off and no page a person is steering goes away.
        if (update.ready && running === 0 && !browser && !starting) {
            const next = update.ready
            update.ready = null
            if (await handOff(next)) return
        }
        try {
            const res = await fetch(`${url}/runner/next`, { headers, signal: AbortSignal.timeout(40_000) })
            if (res.status === 401) await fatal()
            failures = 0
            noticeLatest(res.headers.get('x-crew-runner-latest'))
            if (res.status === 200) {
                const job = await res.json()
                running++
                void handle(job).catch(() => {}).finally(() => running--)
            } else if (res.status !== 204) await sleep(2000)
        } catch {
            failures++
            await sleep(Math.min(30_000, 500 * 2 ** failures))
        }
    }
}

listen(true)

async function start() {
    const stored = await storedUpdate()
    if (stored && (await handOff(stored))) return
    await main()
}
start()
