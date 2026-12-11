#!/usr/bin/env node
// EchoCall Crew runner: gives the bots of one Crew workspace a computer.
// It dials out to Crew Cloud, fetches jobs and runs them in its working folder.
// Copyright 2026 EchoCall. Licensed under the Apache License, Version 2.0.

import { spawn, spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { chown, mkdir, readFile, realpath, rm, stat, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'

const VERSION = '0.3.2'
const MAX_READ = 400_000
const CHUNK = 32_000

function arg(name) {
    const i = process.argv.indexOf(`--${name}`)
    return i > 0 ? process.argv[i + 1] : undefined
}

const url = (arg('url') ?? process.env.CREW_URL ?? '').replace(/\/+$/, '')
const token = arg('token') ?? process.env.CREW_RUNNER_TOKEN ?? ''
const inDocker = process.env.CREW_IN_DOCKER === '1' || existsSync('/.dockerenv')
const workdir = path.resolve(arg('workdir') ?? process.env.CREW_WORKDIR ?? (inDocker ? '/work' : 'crew-work'))
const runAs = process.env.CREW_RUN_AS ?? ''

if (!url || !/^crr_[A-Za-z0-9_-]{43}$/.test(token)) {
    console.error('Usage: node runner.mjs --url <Crew Cloud URL> --token <crr_... token from the app>')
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
    // In a container with a restart policy, exiting would start the runner again and again.
    // It stays idle instead and contacts nobody until the container is replaced or removed.
    if (inDocker) {
        setInterval(() => {}, 2 ** 30)
        return new Promise(() => {})
    }
    process.exit(3)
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
        const child = spawn(sh, [...shArgs, job.command], { cwd, env, ...user, detached: process.platform !== 'win32', windowsHide: true })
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
        let timedOut = false
        const timer = setTimeout(() => {
            timedOut = true
            try {
                if (process.platform === 'win32') spawnSync('taskkill', ['/pid', String(child.pid), '/t', '/f'])
                else process.kill(-child.pid, 'SIGKILL')
            } catch {}
        }, job.timeoutSec * 1000)
        child.on('error', (e) => {
            clearTimeout(timer)
            clearInterval(tick)
            resolve({ error: e.message })
        })
        child.on('close', async (code) => {
            clearTimeout(timer)
            clearInterval(tick)
            flush()
            await sending
            resolve(timedOut ? { exitCode: code ?? 124, error: `stopped after ${job.timeoutSec} s` } : { exitCode: code ?? 1 })
        })
    })
}

/* ---------- the bots' browser ---------- */

// A Chromium without a window, driven over the DevTools protocol on 127.0.0.1 only. It keeps its
// profile in the working folder, so a login a person does for the bot stays for the bot.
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
    try { b.ws.close() } catch {}
    try {
        if (process.platform === 'win32') spawnSync('taskkill', ['/pid', String(b.child.pid), '/t', '/f'], { windowsHide: true })
        else process.kill(-b.child.pid, 'SIGKILL')
    } catch {}
}

async function startBrowser() {
    const exe = findBrowser()
    if (!exe) throw new Error(inDocker ? 'This computer has no browser yet. Set it up again in the app (Rechner) to get one.' : 'No Chrome, Edge or Chromium found on this computer. Install one, or point CREW_BROWSER at it.')
    if (typeof WebSocket === 'undefined') throw new Error('The browser needs Node.js 22 or newer for the runner.')
    const profile = path.join(workdir, '.crew-browser')
    await mkdirs(profile)
    const portFile = path.join(profile, 'DevToolsActivePort')
    await rm(portFile, { force: true })
    const args = ['--headless=new', '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1', `--user-data-dir=${profile}`,
        '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--disable-dev-shm-usage', '--hide-scrollbars', '--mute-audio',
        `--window-size=${VIEW.width},${VIEW.height}`, 'about:blank']
    // In Docker the container is the sandbox; Chromium's own needs rights a container does not give.
    if (inDocker) args.unshift('--no-sandbox')
    const env = { ...process.env, HOME: inDocker ? workdir : process.env.HOME }
    const child = spawn(exe, args, { ...user, env, stdio: 'ignore', windowsHide: true, detached: process.platform !== 'win32' })
    let exited = false
    child.on('exit', () => {
        exited = true
        if (browser?.child === child) browser = null
    })
    let port
    for (let i = 0; i < 150 && !port; i++) {
        if (exited) throw new Error('The browser stopped right after it started.')
        await sleep(100)
        port = existsSync(portFile) ? (await readFile(portFile, 'utf8').catch(() => '')).split('\n')[0]?.trim() : undefined
    }
    if (!port) {
        try { child.kill() } catch {}
        throw new Error('The browser did not start in time.')
    }
    const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()
    const page = targets.find((t) => t.type === 'page') ?? (await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })).json())
    const ws = new WebSocket(page.webSocketDebuggerUrl)
    await new Promise((resolve, reject) => {
        ws.onopen = resolve
        ws.onerror = () => reject(new Error('Could not reach the browser.'))
    })
    let seq = 0
    const pending = new Map()
    const listeners = new Map()
    ws.onmessage = (e) => {
        const msg = JSON.parse(String(e.data))
        if (msg.id && pending.has(msg.id)) {
            const { resolve, reject } = pending.get(msg.id)
            pending.delete(msg.id)
            if (msg.error) reject(new Error(msg.error.message))
            else resolve(msg.result ?? {})
        } else if (msg.method) {
            for (const fn of listeners.get(msg.method) ?? []) fn(msg.params ?? {})
        }
    }
    ws.onclose = () => {
        for (const { reject } of pending.values()) reject(new Error('The browser closed.'))
        pending.clear()
        if (browser?.ws === ws) closeBrowser()
    }
    const send = (method, params = {}) => new Promise((resolve, reject) => {
        const id = ++seq
        pending.set(id, { resolve, reject })
        ws.send(JSON.stringify({ id, method, params }))
        setTimeout(() => {
            if (pending.delete(id)) reject(new Error(`${method} took too long`))
        }, 30_000)
    })
    const on = (method, fn) => listeners.set(method, [...(listeners.get(method) ?? []), fn])
    const b = { child, ws, send, on, loading: false, loaded: [], idle: null, main: null }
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
    b.userAgent ??= (await b.send('Browser.getVersion')).userAgent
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

    let failures = 0
    for (;;) {
        try {
            const res = await fetch(`${url}/runner/next`, { headers, signal: AbortSignal.timeout(40_000) })
            if (res.status === 401) await fatal()
            failures = 0
            if (res.status === 200) void handle(await res.json())
            else if (res.status !== 204) await sleep(2000)
        } catch {
            failures++
            await sleep(Math.min(30_000, 500 * 2 ** failures))
        }
    }
}

process.on('SIGTERM', () => {
    closeBrowser()
    process.exit(0)
})
process.on('SIGINT', () => {
    closeBrowser()
    process.exit(0)
})
main()
