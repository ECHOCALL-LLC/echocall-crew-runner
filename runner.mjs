#!/usr/bin/env node
// EchoCall Crew runner: gives the bots of one Crew workspace a computer.
// It dials out to Crew Cloud, fetches jobs and runs them in its working folder.
// Copyright 2026 EchoCall. Licensed under the Apache License, Version 2.0.

import { execFile, spawn, spawnSync } from 'node:child_process'
import { createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes, timingSafeEqual, verify as verifySignature } from 'node:crypto'
import { constants as fsc, existsSync } from 'node:fs'
import { chmod, lchown, lstat, mkdir, open, readdir, readFile, readlink, realpath, rename, rm, stat, writeFile } from 'node:fs/promises'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { TLSSocket, createSecureContext } from 'node:tls'
import { createBrotliDecompress, createGunzip, createInflate } from 'node:zlib'

const VERSION = '0.7.0'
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

// ---- vault core ----
// The vault ("Tresor"): entries the app sealed to this computer's key. Pure functions only, so
// server/src/vault-crypto.test.ts loads this section on its own; it uses no other name of this file.

const VAULT_KINDS = ['login', 'key', 'bank', 'card', 'other']
/** What a bot may name in `fill`, per kind; `other` names field1 to field6. */
const VAULT_FILL_FIELDS = {
    login: ['username', 'password', 'code'],
    bank: ['holder', 'iban', 'bic'],
    card: ['holder', 'number', 'expiry', 'expiry_month', 'expiry_year', 'cvc'],
    other: ['field1', 'field2', 'field3', 'field4', 'field5', 'field6'],
}
const VAULT_SELECT_FIELDS = new Set(['expiry_month', 'expiry_year'])
const VAULT_INPUT_TYPES = new Set(['', 'text', 'email', 'tel', 'number', 'password'])
const VAULT_SHUT = 'The vault entry does not open on this computer.'

/** Opens an entry sealed by the app (src/lib/vault-seal.ts) for this computer, or throws. */
function vaultOpen(privateKey, publicRaw, computerId, keyId, entryId, sealed) {
    try {
        const parts = String(sealed).split('.')
        if (parts.length !== 4 || parts[0] !== 'cv1') throw new Error(VAULT_SHUT)
        const epk = Buffer.from(parts[1], 'base64url')
        const iv = Buffer.from(parts[2], 'base64url')
        const ct = Buffer.from(parts[3], 'base64url')
        if (epk.length !== 65 || epk[0] !== 4 || iv.length !== 12 || ct.length < 17) throw new Error(VAULT_SHUT)
        const ephemeral = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: epk.subarray(1, 33).toString('base64url'), y: epk.subarray(33).toString('base64url') }, format: 'jwk' })
        const shared = diffieHellman({ privateKey, publicKey: ephemeral })
        const key = Buffer.from(hkdfSync('sha256', shared, epk, Buffer.concat([Buffer.from('crew-vault v1'), publicRaw]), 32))
        const d = createDecipheriv('aes-256-gcm', key, iv)
        d.setAAD(Buffer.from(`crew-vault v1|${entryId}|${computerId}|${keyId}`))
        d.setAuthTag(ct.subarray(ct.length - 16))
        const plain = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()])
        const p = JSON.parse(plain.toString('utf8'))
        const okFields = p && typeof p.fields === 'object' && p.fields !== null && Object.values(p.fields).every((v) => typeof v === 'string')
        if (p?.v !== 1 || p.entry !== entryId || !VAULT_KINDS.includes(p.kind) || !okFields) throw new Error(VAULT_SHUT)
        if (!Array.isArray(p.sites) || !p.sites.every((x) => typeof x === 'string')) throw new Error(VAULT_SHUT)
        return { ...p, secretFields: Array.isArray(p.secretFields) ? p.secretFields.filter((x) => typeof x === 'string') : [] }
    } catch {
        throw new Error(VAULT_SHUT)
    }
}

/** A host belongs to a website when it is the website or one of its subdomains (as in the app). */
function vaultSiteMatches(host, sites) {
    const h = String(host).toLowerCase().replace(/\.$/, '')
    return sites.some((s) => h === s || h.endsWith(`.${s}`))
}

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
function base32Bytes(text) {
    const out = []
    let bits = 0
    let value = 0
    for (const c of text.toUpperCase().replace(/[\s=-]/g, '')) {
        const i = BASE32.indexOf(c)
        if (i < 0) throw new Error('This 2FA key is not valid.')
        value = ((value << 5) | i) & 0xffff
        bits += 5
        if (bits >= 8) {
            out.push((value >>> (bits - 8)) & 255)
            bits -= 8
        }
    }
    return Buffer.from(out)
}

/** The current one-time code of a 2FA key (RFC 6238): the text key, or an otpauth:// address. */
function totpCode(secret, now) {
    let key = String(secret).trim()
    let digits = 6
    let period = 30
    let algorithm = 'sha1'
    if (/^otpauth:\/\//i.test(key)) {
        const u = new URL(key)
        key = u.searchParams.get('secret') ?? ''
        digits = Number(u.searchParams.get('digits') ?? 6)
        period = Number(u.searchParams.get('period') ?? 30)
        algorithm = (u.searchParams.get('algorithm') ?? 'SHA1').toLowerCase()
    }
    if (![6, 7, 8].includes(digits) || !(period >= 10 && period <= 120) || !['sha1', 'sha256', 'sha512'].includes(algorithm)) throw new Error('This 2FA key is not supported.')
    const bytes = base32Bytes(key)
    if (bytes.length < 10) throw new Error('This 2FA key is too short.')
    const counter = Buffer.alloc(8)
    counter.writeBigUInt64BE(BigInt(Math.floor(now / 1000 / period)))
    const h = createHmac(algorithm, bytes).update(counter).digest()
    const o = h[h.length - 1] & 15
    const n = (((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 10 ** digits
    return String(n).padStart(digits, '0')
}

/** The text that goes into a field, or an error a bot can act on. */
function vaultFillValue(entry, field, now) {
    const allowed = VAULT_FILL_FIELDS[entry.kind]
    if (!allowed || !allowed.includes(field)) throw new Error(`An entry of this kind has no field "${String(field).slice(0, 30)}". Fields: ${(allowed ?? []).join(', ') || 'none, it is for commands'}.`)
    if (entry.kind === 'login' && field === 'code') {
        if (!entry.fields.totp) throw new Error('This login has no 2FA key.')
        return totpCode(entry.fields.totp, now)
    }
    if (entry.kind === 'card' && (field === 'expiry_month' || field === 'expiry_year')) {
        const m = /^(\d{2})\/(\d{2})$/.exec(entry.fields.expiry ?? '')
        if (!m) throw new Error('The card has no expiry date in the form MM/YY.')
        return field === 'expiry_month' ? m[1] : `20${m[2]}`
    }
    const v = entry.fields[field]
    if (!v) throw new Error(`This entry has no value for ${field}.`)
    return v
}

/** Null when the value may go into this field; else why not. `el` describes the focused element. */
function vaultFieldFits(kind, field, secretFields, el) {
    const tag = String(el.tag ?? '').toLowerCase()
    const type = String(el.type ?? '').toLowerCase()
    if (el.hidden) return 'The focused field is hidden.'
    if (el.editable || tag === 'textarea') return 'Values from the vault go only into input fields, not into text areas or editors.'
    if (tag === 'select') return VAULT_SELECT_FIELDS.has(field) ? null : 'This value does not go into a list.'
    if (tag !== 'input') return 'No input field has the focus. Click into the field first.'
    const passwordOnly = (kind === 'login' && field === 'password') || (kind === 'other' && secretFields.includes(field))
    if (passwordOnly) return type === 'password' ? null : 'A password goes only into a password field. Click into the password field first.'
    if (kind === 'card' && field === 'cvc') return ['text', 'tel', 'number', 'password', ''].includes(type) ? null : 'The security code goes only into a text, number or password field.'
    // A username, an IBAN or a card number in a password field is a field too far: say so before a login fails.
    // A 2FA code may go there (some sites mask it); for "other" entries the person decides per field.
    if (type === 'password' && kind !== 'other' && field !== 'code') return `The focused field is a password field, and ${field} does not go there. Click into the field for the ${field} first.`
    return VAULT_INPUT_TYPES.has(type) ? null : `Values from the vault do not go into a field of type ${type.slice(0, 20)}.`
}

/** The stand-in a command sees for an API key: the same in every command, worthless anywhere. */
function standIn(seed, entryId) {
    return `crew-vault-${createHmac('sha256', seed).update(entryId).digest('base64url').slice(0, 12)}`
}

/** Replaces every value in a text by `[TRESOR:<name>]`, the longest first. Values under 4 characters are left alone. */
function cleanText(text, values) {
    let out = String(text)
    const list = values.filter((v) => v.value && v.value.length >= 4).sort((a, b) => b.value.length - a.value.length)
    for (const v of list) if (out.includes(v.value)) out = out.split(v.value).join(`[TRESOR:${v.name}]`)
    return out
}

/** Replaces text in a header; `Basic` credentials are decoded, replaced and encoded again. */
function swapBasic(header, map) {
    const swap = (t) => {
        let out = t
        for (const [from, to] of map) if (from && out.includes(from)) out = out.split(from).join(to)
        return out
    }
    const m = /^(Basic)\s+([A-Za-z0-9+/=]+)\s*$/i.exec(header)
    if (m) {
        const plain = Buffer.from(m[2], 'base64').toString('utf8')
        const out = swap(plain)
        return out === plain ? header : `${m[1]} ${Buffer.from(out, 'utf8').toString('base64')}`
    }
    return swap(header)
}
// ---- end vault core ----

// ---- vault proxy ----
// API keys from the vault reach only their websites. A command gets a stand-in in its variable and this
// proxy as HTTPS_PROXY. For a host of one of the command's entries the proxy ends the TLS connection
// itself, with a certificate of its own authority that only the command trusts, and puts the key in place
// of the stand-in in the address and in headers that carry credentials. Never in a body: a body could
// carry the key into something the website shows to others. Answers come back with the key turned into
// the stand-in again. Every other connection passes through untouched, and plain HTTP never gets a key.
// Uses node built-ins and the vault core only, so server/src/vault-proxy.test.ts loads it on its own.

const PROXY_HOP = new Set(['proxy-authorization', 'proxy-connection', 'connection', 'keep-alive', 'transfer-encoding', 'te', 'trailer', 'upgrade'])
/** Headers that carry credentials, by their name: only these get the key. */
const CREDENTIAL_HEADER = /auth|key|token|secret|cookie|session|pass|signature|credential/i
const PROXY_HOST = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/
/** A website's certificate is made again after a week; it is valid for 30 days. */
const LEAF_RENEW_MS = 7 * 24 * 60 * 60_000

/** Swaps every `from` for its `to` in a buffer, the pairs in order. */
function swapBytes(buf, pairs) {
    let out = buf
    for (const [from, to] of pairs) {
        const f = Buffer.from(from)
        if (!f.length || out.indexOf(f) < 0) continue
        const parts = []
        let i = 0
        for (let j = out.indexOf(f); j >= 0; j = out.indexOf(f, i)) {
            parts.push(out.subarray(i, j), Buffer.from(to))
            i = j + f.length
        }
        parts.push(out.subarray(i))
        out = Buffer.concat(parts)
    }
    return out
}

/** The proxy's certificate authority and the key of its website certificates, made fresh in `dir`. */
async function vaultAuthority(dir, openssl) {
    const key = (name) => writeFile(path.join(dir, name), generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 })
    await key('ca.key')
    await key('leaf.key')
    await openssl(['req', '-x509', '-new', '-key', 'ca.key', '-subj', '/CN=EchoCall Crew vault', '-days', '3650',
        '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-addext', 'subjectKeyIdentifier=hash', '-out', 'ca.crt'])
    return readFile(path.join(dir, 'ca.crt'), 'utf8')
}

/**
 * The proxy on 127.0.0.1. `add(entries)` registers one command's entries ({ sites, value, standIn })
 * and returns its proxy credentials; `remove(user)` ends them when the command ends. `upstream` adds
 * options to the requests to the websites (tests use it for their own certificate authority).
 */
function vaultProxy(dir, openssl, upstream = {}) {
    const jobs = new Map()
    const leaves = new Map()
    const open = new Set()
    const agent = new https.Agent({ keepAlive: true, maxSockets: 32 })
    let leafKey = null
    const track = (s) => {
        open.add(s)
        s.on('close', () => open.delete(s))
    }

    function jobOf(header) {
        const m = /^Basic\s+([A-Za-z0-9+/=]+)\s*$/i.exec(String(header ?? ''))
        if (!m) return null
        const plain = Buffer.from(m[1], 'base64').toString('utf8')
        const i = plain.indexOf(':')
        const job = i > 0 ? jobs.get(plain.slice(0, i)) : undefined
        if (!job) return null
        const given = Buffer.from(plain.slice(i + 1))
        const want = Buffer.from(job.secret)
        return given.length === want.length && timingSafeEqual(given, want) ? job : null
    }

    async function leafFor(host) {
        const have = leaves.get(host)
        if (have && Date.now() - have.at < LEAF_RENEW_MS) return have.ctx
        const serial = randomBytes(16)
        serial[0] &= 0x7f
        const ctx = (async () => {
            leafKey ??= await readFile(path.join(dir, 'leaf.key'), 'utf8')
            const cert = await openssl(['req', '-x509', '-new', '-key', 'leaf.key', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-subj', `/CN=${host}`, '-days', '30', '-set_serial', `0x${serial.toString('hex')}`,
                '-addext', `subjectAltName=DNS:${host}`, '-addext', 'extendedKeyUsage=serverAuth', '-addext', 'basicConstraints=critical,CA:FALSE',
                '-addext', 'keyUsage=critical,digitalSignature', '-addext', 'authorityKeyIdentifier=keyid'])
            return createSecureContext({ key: leafKey, cert })
        })()
        leaves.set(host, { at: Date.now(), ctx })
        ctx.catch(() => leaves.delete(host))
        return ctx
    }

    // Requests inside a connection the proxy ended itself: to a website of the command's entries.
    const inner = http.createServer((req, res) => {
        const c = req.socket.crewVault
        const job = c && jobs.get(c.user)
        // The command is over: nothing more goes out in its name.
        if (!job) return void res.writeHead(407, { connection: 'close' }).end()
        const entries = job.entries.filter((e) => vaultSiteMatches(c.host, e.sites))
        const toKey = new Map(entries.map((e) => [e.standIn, e.value]))
        const back = entries.map((e) => [e.value, e.standIn])
        const backMap = new Map(back)
        const headers = {}
        for (const [k, v] of Object.entries(req.headers)) {
            if (PROXY_HOP.has(k)) continue
            const swap = (x) => (CREDENTIAL_HEADER.test(k) ? swapBasic(String(x), toKey) : String(x))
            headers[k] = Array.isArray(v) ? v.map(swap) : swap(v)
        }
        // Answers are looked through for the key: they come unpacked.
        headers['accept-encoding'] = 'identity'
        const up = https.request({ ...upstream, agent, host: c.host, port: c.port, servername: c.host, method: req.method, path: swapBasic(req.url, toKey), headers, rejectUnauthorized: true })
        up.on('response', (r) => {
            const enc = String(r.headers['content-encoding'] ?? 'identity').toLowerCase()
            const unpack = enc === 'gzip' || enc === 'x-gzip' ? createGunzip() : enc === 'deflate' ? createInflate() : enc === 'br' ? createBrotliDecompress() : null
            if (!unpack && enc !== 'identity') {
                r.destroy()
                return void res.writeHead(502, { 'content-type': 'text/plain' }).end(`crew vault: ${c.host} answered in an encoding (${enc.slice(0, 20)}) the vault cannot look through.`)
            }
            const out = {}
            for (const [k, v] of Object.entries(r.headers)) {
                if (PROXY_HOP.has(k) || k === 'content-length' || k === 'content-encoding') continue
                out[k] = Array.isArray(v) ? v.map((x) => swapBasic(String(x), backMap)) : swapBasic(String(v), backMap)
            }
            res.writeHead(r.statusCode ?? 502, out)
            const body = unpack ? r.pipe(unpack) : r
            // A key split across two pieces is found whole: the end of each piece waits for the next.
            const keep = Math.max(0, Math.max(0, ...entries.map((e) => Buffer.byteLength(e.value))) - 1)
            let tail = Buffer.alloc(0)
            body.on('data', (d) => {
                const all = swapBytes(Buffer.concat([tail, d]), back)
                const cut = Math.max(0, all.length - keep)
                tail = all.subarray(cut)
                if (cut && !res.write(all.subarray(0, cut))) {
                    body.pause()
                    res.once('drain', () => body.resume())
                }
            })
            body.on('end', () => res.end(tail))
            body.on('error', () => res.destroy())
        })
        up.on('error', (e) => {
            if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain' })
            res.end(`crew vault: ${c.host} could not be reached (${e.code ?? 'error'}).`)
        })
        res.on('close', () => {
            if (!res.writableFinished) up.destroy()
        })
        req.pipe(up)
    })
    inner.on('clientError', (_e, s) => s.destroy())

    // Plain HTTP passes through as it is: a key never travels unencrypted.
    const server = http.createServer((req, res) => {
        if (!jobOf(req.headers['proxy-authorization'])) return void res.writeHead(407, { 'proxy-authenticate': 'Basic realm="crew"', connection: 'close' }).end()
        let target
        try {
            target = new URL(req.url)
        } catch {
            return void res.writeHead(400).end()
        }
        if (target.protocol !== 'http:') return void res.writeHead(400).end()
        const headers = {}
        for (const [k, v] of Object.entries(req.headers)) if (!PROXY_HOP.has(k)) headers[k] = v
        const up = http.request({ host: target.hostname, port: target.port || 80, method: req.method, path: `${target.pathname}${target.search}`, headers, lookup: upstream.lookup }, (r) => {
            const out = {}
            for (const [k, v] of Object.entries(r.headers)) if (!PROXY_HOP.has(k)) out[k] = v
            res.writeHead(r.statusCode ?? 502, out)
            r.pipe(res)
        })
        up.on('error', () => {
            if (!res.headersSent) res.writeHead(502)
            res.end()
        })
        res.on('close', () => {
            if (!res.writableFinished) up.destroy()
        })
        req.pipe(up)
    })
    server.on('connection', track)
    server.on('clientError', (_e, s) => s.destroy())
    server.on('connect', (req, socket, head) => {
        socket.on('error', () => socket.destroy())
        const job = jobOf(req.headers['proxy-authorization'])
        if (!job) return void socket.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="crew"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
        const at = req.url.lastIndexOf(':')
        const host = req.url.slice(0, at).replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '')
        const port = Number(req.url.slice(at + 1))
        if (at < 1 || !Number.isInteger(port) || port < 1 || port > 65535) return void socket.end('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
        if (!(PROXY_HOST.test(host) && job.entries.some((e) => vaultSiteMatches(host, e.sites)))) {
            let through = false
            const up = net.connect({ host, port, lookup: upstream.lookup }, () => {
                through = true
                socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
                if (head?.length) up.write(head)
                up.pipe(socket)
                socket.pipe(up)
            })
            track(up)
            up.on('error', () => (through ? socket.destroy() : socket.end('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')))
            socket.on('close', () => up.destroy())
            return
        }
        leafFor(host).then(
            (secureContext) => {
                if (socket.destroyed) return
                socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
                if (head?.length) socket.unshift(head)
                const tlsSocket = new TLSSocket(socket, { isServer: true, secureContext, ALPNProtocols: ['http/1.1'] })
                tlsSocket.crewVault = { user: job.user, host, port }
                tlsSocket.on('error', () => tlsSocket.destroy())
                track(tlsSocket)
                inner.emit('connection', tlsSocket)
            },
            () => socket.end('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'),
        )
    })

    return {
        listen: () => new Promise((resolve, reject) => {
            server.once('error', reject)
            server.listen(0, '127.0.0.1', () => resolve(server.address().port))
        }),
        add(entries) {
            const user = `job-${randomBytes(6).toString('hex')}`
            const secret = randomBytes(18).toString('base64url')
            jobs.set(user, { user, secret, entries })
            return { user, secret }
        },
        remove: (user) => void jobs.delete(user),
        close() {
            jobs.clear()
            server.close()
            inner.close()
            for (const s of open) s.destroy()
            agent.destroy()
        },
    }
}
// ---- end vault proxy ----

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
    stopDesk()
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
    stopVaultProxy()
    stopDesk()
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
    if (user.uid !== undefined) await lchown(p, user.uid, user.gid).catch(() => {})
}

/**
 * A small program run as the commands' user, in the working folder. When the runner is root and the
 * bots work as another user, every read and write a bot asks for runs this way: the bot gets exactly
 * the rights of its commands, never root's (which would reach the vault's key, the browser's profile,
 * or through a link a file of the system).
 */
function asCommands(args, input) {
    return new Promise((resolve) => {
        // `input`: text for its input, or an open file it reads as its input.
        const stdin = typeof input === 'number' ? input : input === undefined ? 'ignore' : 'pipe'
        const child = spawn(args[0], args.slice(1), { cwd: workdir, env: { PATH: process.env.PATH, LANG: 'C.UTF-8', HOME: workdir }, ...user, stdio: [stdin, 'pipe', 'pipe'], windowsHide: true })
        const out = []
        let err = ''
        child.stdout.on('data', (d) => out.push(d))
        child.stderr.on('data', (d) => (err += d))
        child.on('error', (e) => resolve({ code: -1, out: Buffer.alloc(0), err: e.message }))
        child.on('close', (code) => resolve({ code, out: Buffer.concat(out), err }))
        if (typeof input === 'string') {
            child.stdin.on('error', () => {})
            child.stdin.end(input)
        }
    })
}
const switchesUser = user.uid !== undefined
/** Why a program run for a read or write failed: the system's reason at the end of its last line ("Permission denied"). */
const reason = (r) => (r.err.trim().split('\n').pop() ?? '').split(': ').pop().slice(0, 200) || `exit code ${r.code}`

async function readForBot(p) {
    const file = await inside(p)
    if (switchesUser) {
        const r = await asCommands(['head', '-c', String(MAX_READ + 1), '--', file])
        if (r.code !== 0) throw new Error(`${p} could not be read: ${reason(r)}`)
        if (r.out.length > MAX_READ) throw new Error(`${p} is larger than ${MAX_READ} bytes; read parts of it with a command`)
        return r.out.toString('utf8')
    }
    const info = await stat(file)
    if (info.size > MAX_READ) throw new Error(`${p} is larger than ${MAX_READ} bytes; read parts of it with a command`)
    return readFile(file, 'utf8')
}

async function writeForBot(p, content) {
    const file = await inside(p)
    if (switchesUser) {
        const r = await asCommands(['sh', '-c', 'umask 002; mkdir -p -- "$(dirname -- "$1")" && cat > "$1"', 'sh', file], String(content ?? ''))
        if (r.code !== 0) throw new Error(`${p} could not be written: ${reason(r)}`)
        return
    }
    await mkdirs(path.dirname(file))
    await writeFile(file, content, 'utf8')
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

/* ---------- the vault on this computer ---------- */

// The vault opens only where commands cannot reach the runner: in Docker, with the runner as root and every
// command as another user. Its private key lives in /work (so it survives restarts and updates) in a folder
// only root may enter; the proxy's certificate authority is made fresh at each start outside /work.
const vaultIsolated = inDocker && process.platform !== 'win32' && process.getuid?.() === 0 && user.uid !== undefined && user.uid !== 0
const VAULT_DIR = path.join(workdir, '.crew-vault')
const VAULT_CA = path.join(updateDir, 'vault-ca')
const VAULT_SHARE = '/run/crew-vault'
const SYSTEM_CAS = ['/etc/ssl/certs/ca-certificates.crt', '/etc/pki/tls/certs/ca-bundle.crt']
const vault = { ready: false, privateKey: null, publicRaw: null, keyId: '', seed: null, computerId: '', values: [], proxy: null, listening: null }

const opensslIn = (dir) => (args) =>
    new Promise((resolve, reject) =>
        execFile('openssl', args, { cwd: dir, timeout: 20_000, maxBuffer: 1 << 20 }, (e, out, err) => (e ? reject(new Error(`openssl: ${String(err || e.message).trim().slice(0, 200)}`)) : resolve(out))))

/**
 * The vault's private key: read only from a folder and a file root owns and nobody else may read, never
 * through a link. Anything else in its place was not made by the runner: it is moved aside, unused, and a
 * new key takes its place (the app then seals the entries for this computer once more).
 */
async function vaultKeyPem() {
    const file = path.join(VAULT_DIR, 'key.pem')
    const fresh = async (replaced) => {
        await mkdir(VAULT_DIR, { mode: 0o700 })
        await chmod(VAULT_DIR, 0o700)
        const pem = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey.export({ type: 'pkcs8', format: 'pem' })
        const fh = await open(file, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | fsc.O_NOFOLLOW, 0o600)
        try {
            await fh.writeFile(pem)
            await fh.sync()
        } finally {
            await fh.close()
        }
        console.log(replaced
            ? 'Made a new vault key for this computer. Entries are sealed to it once they are entered again in the app.'
            : 'Made the vault key of this computer.')
        return pem
    }
    let dir
    try {
        dir = await lstat(VAULT_DIR)
    } catch (e) {
        if (e.code === 'ENOENT') return fresh(false)
        throw e
    }
    try {
        if (!dir.isDirectory() || dir.uid !== 0 || (dir.mode & 0o777) !== 0o700) throw new Error('refused')
        const fh = await open(file, fsc.O_RDONLY | fsc.O_NOFOLLOW)
        try {
            const st = await fh.stat()
            if (!st.isFile() || st.uid !== 0 || (st.mode & 0o077) !== 0 || st.nlink !== 1 || st.size > 8192) throw new Error('refused')
            const pem = await fh.readFile('utf8')
            if (createPrivateKey(pem).asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new Error('refused')
            return pem
        } finally {
            await fh.close()
        }
    } catch {
        const aside = `${VAULT_DIR}.refused-${Date.now()}`
        await rename(VAULT_DIR, aside)
        console.warn(`${VAULT_DIR} was not the runner's own; it is kept as ${aside} and not used.`)
        return fresh(true)
    }
}

/**
 * /work belongs to root and the commands' group, with the sticky bit: commands create, change and remove
 * what is theirs, but can neither move nor replace what is not (the vault's key, the browser's profile and
 * downloads). As the owner of /work they could rename anything in it, sticky bit or not.
 */
async function sealWork() {
    if (vaultIsolated) await ownFolder(workdir, 0, user.gid, 0o1770)
}
/** /work is root's now: git refuses a repository in it unless told it is safe (repositories below it are the commands' own). */
const WORK_GIT = vaultIsolated ? { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'safe.directory', GIT_CONFIG_VALUE_0: workdir } : {}

/** Opens the vault at start: the key, the proxy's certificate authority, and the bundle commands trust. */
async function startVault() {
    if (!vaultIsolated) return
    // The browser's folders are sealed off at once, not only when a bot first opens the browser.
    await sealWork()
        .then(() => browserHome(path.join(workdir, '.crew-browser')))
        .catch((e) => console.warn(`The browser's folders could not be sealed off: ${String(e?.message ?? e).slice(0, 200)}`))
    try {
        await sealWork()
        const privateKey = createPrivateKey(await vaultKeyPem())
        const jwk = createPublicKey(privateKey).export({ format: 'jwk' })
        vault.publicRaw = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')])
        vault.keyId = createHash('sha256').update(vault.publicRaw).digest('hex').slice(0, 16)
        vault.seed = createHash('sha256').update('crew-vault stand-in\0').update(privateKey.export({ type: 'pkcs8', format: 'der' })).digest()
        vault.privateKey = privateKey
        await rm(VAULT_CA, { recursive: true, force: true })
        await mkdir(VAULT_CA, { recursive: true, mode: 0o700 })
        await chmod(VAULT_CA, 0o700)
        const ca = await vaultAuthority(VAULT_CA, opensslIn(VAULT_CA))
        const system = (await Promise.all(SYSTEM_CAS.map((f) => readFile(f, 'utf8').catch(() => '')))).find(Boolean) ?? ''
        await rm(VAULT_SHARE, { recursive: true, force: true })
        await mkdir(VAULT_SHARE, { mode: 0o755 })
        await chmod(VAULT_SHARE, 0o755)
        await writeFile(path.join(VAULT_SHARE, 'ca.crt'), ca, { mode: 0o644, flag: 'wx' })
        await writeFile(path.join(VAULT_SHARE, 'ca-bundle.crt'), `${system.trimEnd()}\n${ca}`, { mode: 0o644, flag: 'wx' })
        vault.ready = true
    } catch (e) {
        console.warn(`The vault is off on this computer: ${String(e?.message ?? e).slice(0, 200)}`)
    }
}

/** Stops the proxy, before another runner version takes over this process. */
function stopVaultProxy() {
    vault.proxy?.close()
    vault.proxy = null
    vault.listening = null
}

/** Values of an opened entry that never leave the runner: every answer is cleaned of them from now on. */
function remember(name, entry) {
    const secret = { login: ['password', 'totp'], key: ['value'], bank: ['iban'], card: ['number'], other: Object.keys(entry.fields) }[entry.kind] ?? []
    for (const f of secret) {
        const v = entry.fields[f]
        if (typeof v === 'string' && v.length >= 4 && !vault.values.some((x) => x.value === v)) vault.values.push({ name, value: v })
    }
}

const clean = (text) => (vault.values.length ? cleanText(text, vault.values) : text)
/** How much of a stream waits for the next piece, so a value split across two pieces is cleaned whole. */
const holdBack = () => Math.max(0, vault.values.reduce((m, v) => Math.max(m, v.value.length), 0) - 1)

/** Names a command relies on, the runner's own and its proxy's: an API key may not take them. */
const RESERVED = new Set(['PATH', 'HOME', 'USER', 'LOGNAME', 'SHELL', 'PWD', 'OLDPWD', 'LANG', 'TERM', 'CI', 'TMPDIR', 'HOSTNAME', 'NODE_OPTIONS', 'NPM_CONFIG_PREFIX', 'LD_PRELOAD', 'LD_LIBRARY_PATH', 'BASH_ENV', 'ENV', 'IFS', 'PS4', 'PROMPT_COMMAND',
    'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'CURL_CA_BUNDLE', 'REQUESTS_CA_BUNDLE', 'GIT_SSL_CAINFO', 'PIP_CERT', 'NODE_EXTRA_CA_CERTS', 'NODE_USE_ENV_PROXY', 'NODE_TLS_REJECT_UNAUTHORIZED'])
const VAULT_ENV = /^[A-Z][A-Z0-9_]{1,63}$/
const reservedEnv = (name) => RESERVED.has(name) || name.startsWith('CREW_') || name.startsWith('NPM_CONFIG_') || name.startsWith('GIT_CONFIG')

/**
 * The API keys of one command: opened here, each checked against what was sealed with it (an API key,
 * its variable), then given to the proxy. The command gets stand-ins and the way through the proxy;
 * `done` ends that way when the command ends.
 */
async function vaultForCommand(job) {
    if (!Array.isArray(job.vault) || !job.vault.length) return { env: {}, done: () => {} }
    if (!vault.ready || !vault.computerId) throw new Error('This computer cannot open the vault.')
    const entries = []
    const env = {}
    for (const item of job.vault) {
        const name = String(item?.name ?? '').slice(0, 60)
        const e = vaultOpen(vault.privateKey, vault.publicRaw, vault.computerId, vault.keyId, String(item?.entryId ?? ''), String(item?.payload ?? ''))
        const variable = String(e.env ?? '')
        if (e.kind !== 'key' || variable !== item.env || !VAULT_ENV.test(variable) || reservedEnv(variable) || !e.fields.value || env[variable]) {
            throw new Error(`The vault entry ${name} cannot be used in a command.`)
        }
        remember(name, e)
        const stand = standIn(vault.seed, String(item.entryId))
        entries.push({ sites: e.sites, value: e.fields.value, standIn: stand })
        env[variable] = stand
    }
    vault.proxy ??= vaultProxy(VAULT_CA, opensslIn(VAULT_CA))
    vault.listening ??= vault.proxy.listen().catch((e) => {
        vault.listening = null
        throw e
    })
    const port = await vault.listening
    const proxy = vault.proxy
    const { user: id, secret } = proxy.add(entries)
    const via = `http://${id}:${secret}@127.0.0.1:${port}`
    const bundle = path.join(VAULT_SHARE, 'ca-bundle.crt')
    Object.assign(env, {
        HTTP_PROXY: via, HTTPS_PROXY: via, http_proxy: via, https_proxy: via, NO_PROXY: 'localhost,127.0.0.1,::1', no_proxy: 'localhost,127.0.0.1,::1',
        SSL_CERT_FILE: bundle, CURL_CA_BUNDLE: bundle, REQUESTS_CA_BUNDLE: bundle, GIT_SSL_CAINFO: bundle, PIP_CERT: bundle,
        NODE_EXTRA_CA_CERTS: path.join(VAULT_SHARE, 'ca.crt'), NODE_USE_ENV_PROXY: '1',
    })
    return { env, done: () => proxy.remove(id) }
}

function exec(job) {
    return new Promise(async (resolve) => {
        let cwd
        try {
            cwd = await inside(job.cwd || '.')
            if (!(await stat(cwd)).isDirectory()) throw new Error(`${job.cwd} is not a folder`)
        } catch (e) {
            return resolve({ error: e.message })
        }
        // API keys from the vault: stand-ins in their variables, the key itself only in the proxy.
        let keys
        try {
            keys = await vaultForCommand(job)
        } catch (e) {
            return resolve({ error: e.message })
        }
        const env = { ...process.env, HOME: inDocker ? workdir : process.env.HOME, CI: '1', TERM: 'dumb', ...WORK_GIT, ...keys.env }
        // No input: a command that asks something gets an end of input at once instead of waiting until its time is up.
        const child = spawn(sh, [...shArgs, job.command], { cwd, env, ...user, stdio: ['ignore', 'pipe', 'pipe'], detached: process.platform !== 'win32', windowsHide: true })
        const cmd = { child, since: Date.now(), ended: false, group: null }
        running.set(job.id, cmd)
        // A command still running after a second may be one that is stopped later: its group is known by then.
        const lookup = gitBash ? setTimeout(() => void gitBashGroup(child.pid).then((g) => (cmd.group ??= cmd.ended ? null : g)), GROUP_LOOKUP_MS) : null
        let buffer = { out: '', err: '' }
        const grew = { out: false, err: false }
        let sending = Promise.resolve()
        // Every piece is cleaned of the vault's values. An unfinished line's end waits for the next piece, so a value
        // split across two reads is found whole; only while more is coming (one tick), so the order of output and
        // errors stays as the command wrote them.
        const flush = (last = false) => {
            for (const stream of ['out', 'err']) {
                const cleaned = clean(buffer[stream])
                const open = cleaned.length - (cleaned.lastIndexOf('\n') + 1)
                const hold = last || !grew[stream] ? 0 : Math.min(open, holdBack())
                grew[stream] = false
                const data = cleaned.slice(0, cleaned.length - hold)
                buffer[stream] = cleaned.slice(cleaned.length - hold)
                if (!data) continue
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
        child.stdout.on('data', (d) => {
            buffer.out += d
            grew.out = true
        })
        child.stderr.on('data', (d) => {
            buffer.err += d
            grew.err = true
        })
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
            keys.done()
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
            flush(true)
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

// The browser runs as a user of its own: commands cannot read its profile (logins, cookies) nor what the
// vault fills in. A numeric uid needs no entry in /etc/passwd, so an older image works too.
const BROWSER_UID = 61000
const AUTO_ATTACH = { autoAttach: true, waitForDebuggerOnStart: false, flatten: true, filter: [{ type: 'iframe', exclude: false }, { exclude: true }] }

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v)
const tool = (cmd, args) =>
    new Promise((resolve, reject) =>
        execFile(cmd, args, { timeout: 120_000 }, (e) => (e ? reject(new Error(`The browser's profile could not be handed over: ${e.message.slice(0, 200)}`)) : resolve())))

// What an older profile (from when the browser ran as the commands' user) keeps when it is handed over:
// the logins, that is cookies and what sites stored. Whatever runs code or changes the browser goes,
// whatever a command may have put there: service workers, caches, extensions, settings.
const PROFILE_KEEPS = new Map([
    ['', new Set(['Default'])],
    ['Default', new Set(['Cookies', 'Cookies-journal', 'Network', 'Local Storage', 'Session Storage', 'IndexedDB'])],
    ['Default/Network', new Set(['Cookies', 'Cookies-journal'])],
])

/**
 * Hands an older profile to the browser's user: first owner and rights (links not followed), so no
 * command can add anything while it is pruned; then all but the logins goes, and with it every link,
 * every file with a second name elsewhere, and anything that is neither a file nor a folder.
 */
async function handOver(profile) {
    await tool('chown', ['-R', '-P', '-h', `${BROWSER_UID}:${user.gid}`, '--', profile])
    await tool('chmod', ['-R', 'go-rwx', '--', profile])
    const prune = async (dir, rel) => {
        for (const name of await readdir(dir)) {
            const p = path.join(dir, name)
            const r = rel ? `${rel}/${name}` : name
            const st = await lstat(p)
            const listed = PROFILE_KEEPS.get(rel)
            const plain = st.isDirectory() || (st.isFile() && st.nlink === 1)
            if (!plain || (listed && !listed.has(name))) await rm(p, { recursive: true, force: true })
            else if (st.isDirectory()) await prune(p, r)
        }
    }
    await prune(profile, '')
}

/** A folder of the runner's in /work, opened without following a link, so its owner and mode are set on the folder itself. */
async function ownFolder(dir, uid, gid, mode) {
    let st = await lstat(dir).catch(() => null)
    if (st && !st.isDirectory()) {
        await rename(dir, `${dir}.moved-${Date.now()}`)
        st = null
    }
    if (!st) await mkdir(dir, { mode: mode & 0o777 })
    const fh = await open(dir, fsc.O_RDONLY | fsc.O_DIRECTORY | fsc.O_NOFOLLOW)
    try {
        const before = await fh.stat()
        await fh.chown(uid, gid)
        await fh.chmod(mode)
        return before
    } finally {
        await fh.close()
    }
}

/** Where the browser saves downloads: its own folder when sealed off (they reach ~/Downloads when done), else ~/Downloads. */
const browserDownloads = () => path.join(workdir, vaultIsolated ? '.crew-downloads' : 'Downloads')

/**
 * Where and as whom the browser runs. Sealed off: its profile and its downloads folder belong to its own
 * user, in /work, which root owns (see sealWork), so commands can neither read nor replace them; an
 * older profile of the commands' user is handed over with its logins only.
 */
async function browserHome(profile) {
    if (!vaultIsolated) {
        await mkdirs(profile)
        await mkdirs(browserDownloads())
        return { ...user }
    }
    await sealWork()
    const before = await ownFolder(profile, BROWSER_UID, user.gid, 0o700)
    if (before.uid !== BROWSER_UID) await handOver(profile)
    // Downloads cut off by a closed browser are not finished: they go.
    const downloads = browserDownloads()
    await ownFolder(downloads, BROWSER_UID, user.gid, 0o700)
    for (const f of await readdir(downloads)) await rm(path.join(downloads, f), { recursive: true, force: true })
    return { uid: BROWSER_UID, gid: user.gid }
}

const downloadName = (s) => path.basename(String(s ?? '').replace(/\\/g, '/')).replace(/[\x00-\x1f\x7f]/g, '').replace(/^[.\s-]+/, '').trim().slice(-150) || 'download'

/**
 * A finished download of the sealed-off browser goes to ~/Downloads as a file of the commands' user, under
 * a name free there. The runner opens it without following a link and hands only the open file to a
 * program of the commands' user, which writes it; root writes nothing where commands can write.
 */
async function deliverDownload(guid, suggested) {
    if (!/^[A-Za-z0-9-]{8,64}$/.test(String(guid))) return
    const src = path.join(browserDownloads(), guid)
    let fh
    try {
        fh = await open(src, fsc.O_RDONLY | fsc.O_NOFOLLOW)
        const st = await fh.stat()
        if (!st.isFile() || st.uid !== BROWSER_UID || st.nlink !== 1) return
        const name = downloadName(suggested)
        const dir = path.join(workdir, 'Downloads')
        for (let i = 0; i < 100; i++) {
            const file = path.join(dir, i ? name.replace(/(\.[^.]*)?$/, ` (${i})$1`) : name)
            if (await lstat(file).then(() => true, () => false)) continue
            const r = await asCommands(['sh', '-c', 'umask 002; mkdir -p -- "$(dirname -- "$1")" && set -C && cat > "$1"', 'sh', file], fh.fd)
            if (r.code === 0) return void console.log(`Download saved: ${file}`)
            if (!/exists/i.test(r.err)) return void console.warn(`A download could not be saved: ${reason(r)}`)
        }
    } catch (e) {
        console.warn(`A download could not be saved: ${String(e?.message ?? e).slice(0, 200)}`)
    } finally {
        await fh?.close().catch(() => {})
        await rm(src, { force: true }).catch(() => {})
    }
}

/** No saved passwords, no autofill and no proxy of the profile's own: the vault fills in, nothing else. */
async function browserPreferences(profile, who) {
    const dir = path.join(profile, 'Default')
    const st = await lstat(dir).catch(() => null)
    if (st && !st.isDirectory()) await rm(dir, { force: true })
    if (!st?.isDirectory()) {
        await mkdir(dir, { mode: 0o700 })
        if (vaultIsolated) await lchown(dir, who.uid, who.gid)
    }
    const file = path.join(dir, 'Preferences')
    let prefs = {}
    try {
        const fh = await open(file, fsc.O_RDONLY | (fsc.O_NOFOLLOW ?? 0))
        try {
            if ((await fh.stat()).size < 5_000_000) prefs = JSON.parse(await fh.readFile('utf8'))
        } finally {
            await fh.close()
        }
    } catch {}
    if (!isObject(prefs)) prefs = {}
    prefs.credentials_enable_service = false
    prefs.profile = { ...(isObject(prefs.profile) ? prefs.profile : {}), password_manager_enabled: false }
    prefs.autofill = { ...(isObject(prefs.autofill) ? prefs.autofill : {}), profile_enabled: false, credit_card_enabled: false }
    delete prefs.proxy
    const tmp = path.join(dir, `.crew-prefs-${randomBytes(6).toString('hex')}`)
    const fh = await open(tmp, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | (fsc.O_NOFOLLOW ?? 0), 0o600)
    try {
        await fh.writeFile(JSON.stringify(prefs))
        if (vaultIsolated) await fh.chown(who.uid, who.gid)
    } finally {
        await fh.close()
    }
    await rename(tmp, file)
}

// Scripts the runner runs in a world of its own in a frame (Page.createIsolatedWorld): the page's scripts
// see neither them nor the reference to the field they keep.
const PROBE = `(() => {
    const a = document.activeElement
    globalThis.__crewTarget = a
    const url = location.href
    if (!a || a === document.body || a === document.documentElement) return { url, none: true }
    const tag = a.tagName.toLowerCase()
    if (tag === 'iframe' || tag === 'frame') return { url, frame: true }
    const st = getComputedStyle(a)
    const box = a.getBoundingClientRect()
    const hidden = (tag === 'input' && a.type === 'hidden') || a.hidden || st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) < 0.1 || box.width < 2 || box.height < 2
    return { url, tag, type: tag === 'input' ? String(a.type || 'text').toLowerCase() : '', editable: a.isContentEditable === true, hidden }
})()`
// Puts the value into exactly the field that was checked, in one go: a page that moves the focus in between catches nothing.
const INSERT = `function (value, type, isSelect) {
    const a = globalThis.__crewTarget
    if (!a || !a.isConnected || document.activeElement !== a) return 'moved'
    if (isSelect) {
        if (a.tagName !== 'SELECT') return 'moved'
        const want = [value, String(Number(value)), value.slice(-2)]
        const o = Array.from(a.options).find((x) => want.includes(x.value) || want.includes(x.text.trim()))
        if (!o) return 'nooption'
        a.value = o.value
    } else {
        if (a.tagName !== 'INPUT' || String(a.type || 'text').toLowerCase() !== type) return 'moved'
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(a, value)
        a.style.setProperty('-webkit-text-security', 'disc', 'important')
    }
    a.dispatchEvent(new Event('input', { bubbles: true }))
    a.dispatchEvent(new Event('change', { bubbles: true }))
    return 'ok'
}`
const MASK = `function (values) {
    for (const el of document.querySelectorAll('input')) {
        const v = el.value
        if (v && values.some((x) => v.includes(x))) el.style.setProperty('-webkit-text-security', 'disc', 'important')
    }
    return true
}`

const urlOf = (u) => {
    try {
        return new URL(String(u))
    } catch {
        return null
    }
}

/** Every frame of the page with the session that reaches it: frames in other processes have their own. */
async function framesOf(b) {
    const out = []
    for (const sid of [b.session, ...b.subs]) {
        let tree
        try {
            tree = (await b.call('Page.getFrameTree', {}, sid)).frameTree
        } catch {
            continue
        }
        const walk = (n) => {
            if (!n?.frame) return
            out.push({ sid, id: n.frame.id, url: n.frame.url ?? '' })
            for (const c of n.childFrames ?? []) walk(c)
        }
        walk(tree)
    }
    return out
}

const world = async (b, frameId, sid) => (await b.call('Page.createIsolatedWorld', { frameId, worldName: 'crew-vault' }, sid)).executionContextId

/** The field that has the focus: followed from the page through every frame that holds it. */
async function focusedField(b) {
    const frames = await framesOf(b)
    if (!frames.length) throw new Error('The page is not ready yet.')
    // A frame in another process is reached through its own session, not its parent's.
    const sidOf = new Map(frames.map((f) => [f.id, f.sid]))
    let frameId = frames[0].id
    let page = ''
    for (let depth = 0; depth < 8; depth++) {
        const sid = sidOf.get(frameId)
        if (!sid) break
        const ctx = await world(b, frameId, sid)
        const p = (await b.call('Runtime.evaluate', { expression: PROBE, contextId: ctx, returnByValue: true }, sid)).result?.value
        if (depth === 0) page = p?.url ?? ''
        if (!p || p.none) break
        if (!p.frame) return { page, field: { ...p, sid, ctx } }
        const held = await b.call('Runtime.evaluate', { expression: 'globalThis.__crewTarget', contextId: ctx }, sid)
        const node = await b.call('DOM.describeNode', { objectId: held.result?.objectId }, sid)
        frameId = node.node?.frameId
        if (!frameId) break
    }
    return { page, field: null }
}

/**
 * Fills one field of a vault entry into the focused field (see the spec, steps 1 to 7): the entry opens
 * here only; the page and the field's frame must be https and belong to the entry's websites (a login's
 * field too), or, for an entry without websites, the page must be the website its owner approved; the
 * field must fit the value. The value is masked and remembered until the browser closes.
 */
async function fillField(b, job) {
    if (!vault.ready || !vault.computerId) throw new Error('This computer cannot open the vault.')
    const v = isObject(job.vault) ? job.vault : {}
    const name = String(v.name ?? '').slice(0, 60)
    const e = vaultOpen(vault.privateKey, vault.publicRaw, vault.computerId, vault.keyId, String(v.entryId ?? ''), String(v.payload ?? ''))
    if (e.kind === 'key') throw new Error('An API key is for commands, not for the browser.')
    const field = String(job.field ?? '')
    const value = vaultFillValue(e, field, Date.now())
    const { page, field: el } = await focusedField(b)
    const top = urlOf(page)
    if (!top || top.protocol !== 'https:') throw new Error('Values from the vault go only to pages that use https.')
    if (e.sites.length ? !vaultSiteMatches(top.hostname, e.sites) : top.hostname !== String(job.host ?? '')) {
        throw new Error(e.sites.length ? `This entry is only for ${e.sites.join(', ')}, and this page is ${top.hostname}.` : `This entry was allowed on ${String(job.host ?? '').slice(0, 100)} only, and this page is ${top.hostname}.`)
    }
    if (!el) throw new Error('No field has the focus. Click into the field first, then fill.')
    const where = urlOf(el.url)
    if (!where || where.protocol !== 'https:') throw new Error('The field is in a part of the page that does not use https.')
    if (e.kind === 'login' && !vaultSiteMatches(where.hostname, e.sites)) throw new Error(`The field belongs to ${where.hostname}, not to ${e.sites.join(', ')}.`)
    const wrong = vaultFieldFits(e.kind, field, e.secretFields, el)
    if (wrong) throw new Error(wrong)
    const r = await b.call('Runtime.evaluate', { expression: `(${INSERT})(${JSON.stringify(value)}, ${JSON.stringify(el.type)}, ${el.tag === 'select'})`, contextId: el.ctx, returnByValue: true }, el.sid)
    const said = r.result?.value
    if (said !== 'ok') throw new Error(said === 'nooption' ? 'The list has no choice for this value.' : 'The field changed before the value went in. Click into the field again, then fill.')
    if (!b.filled.some((x) => x.value === value)) b.filled.push({ name, value })
    b.filledHosts.add(where.hostname)
    remember(name, e)
    await settle(b, 300)
}

/** Before every picture: inputs that hold a value the vault filled are masked again, also after a "show password". */
async function maskFilled(b) {
    const values = b.filled.map((x) => x.value).filter((x) => x.length >= 4)
    if (!values.length) return
    for (const f of await framesOf(b)) {
        if (!b.filledHosts.has(urlOf(f.url)?.hostname ?? '')) continue
        try {
            const ctx = await world(b, f.id, f.sid)
            await b.call('Runtime.evaluate', { expression: `(${MASK})(${JSON.stringify(values)})`, contextId: ctx, returnByValue: true }, f.sid)
        } catch {}
    }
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

/** `desk`: visible on the desktop. Without one it stays without a window, as on an older image. */
async function startBrowser(desk) {
    const exe = findBrowser()
    if (!exe) throw new Error(inDocker ? 'This computer has no browser yet. Set it up again in the app (Rechner) to get one.' : 'No Chrome, Edge or Chromium found on this computer. Install one, or point CREW_BROWSER at it.')
    const profile = path.join(workdir, '.crew-browser')
    const who = await browserHome(profile)
    // Left by runners before 0.5.0, which opened a port.
    await rm(path.join(profile, 'DevToolsActivePort'), { force: true })
    // Chromium marks the profile it uses with SingletonLock, a link to "<host name>-<process>". The profile
    // stays in the work folder when the container is made anew (set up again, a new image), the host name
    // does not: Chromium then takes the profile for one in use on another computer and stops at once,
    // on every start from then on. This runner starts the only browser on this profile, so a mark of
    // another host is a leftover. A mark of this host Chromium checks itself.
    const lock = await readlink(path.join(profile, 'SingletonLock')).catch(() => null)
    if (lock !== null && lock.slice(0, lock.lastIndexOf('-')) !== os.hostname()) {
        for (const f of ['SingletonLock', 'SingletonSocket', 'SingletonCookie']) await rm(path.join(profile, f), { force: true })
    }
    // Certificates trusted by the profile alone have no place in it: only the system's count.
    if (vaultIsolated) await rm(path.join(profile, '.pki'), { recursive: true, force: true })
    await browserPreferences(profile, who)
    const args = [...(desk ? ['--start-maximized', '--window-position=0,0', '--disable-session-crashed-bubble', '--password-store=basic', `--lang=${desk.lang}`] : ['--headless=new', '--hide-scrollbars']), '--remote-debugging-pipe', `--user-data-dir=${profile}`,
        '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--disable-dev-shm-usage', '--mute-audio', '--disable-extensions',
        `--window-size=${VIEW.width},${VIEW.height}`, 'about:blank']
    // In Docker the container is the sandbox; Chromium's own needs rights a container does not give.
    if (inDocker) args.unshift('--no-sandbox')
    const env = { ...process.env, HOME: vaultIsolated ? profile : inDocker ? workdir : process.env.HOME, ...(desk ? screenEnv(desk, 'browser') : {}) }
    // The browser reads the protocol on its file 3 and answers on file 4.
    const child = spawn(exe, args, { ...who, env, stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'], windowsHide: true, detached: process.platform !== 'win32' })
    const pipe = child.stdio[3]
    const answers = child.stdio[4]
    let seq = 0
    let closed = false
    const pending = new Map()
    // Every tab and window with what is known of it. Without a desktop there is one; on it people and pages open more.
    const pages = new Map()
    const b = {
        child, pipe, desk, page: null, idle: null, filled: [], filledHosts: new Set(),
        get session() { return b.page?.session ?? null },
        get subs() { return b.page?.subs ?? new Set() },
        get loading() { return b.page?.loading ?? false },
        set loading(v) { if (b.page) b.page.loading = v },
        get loaded() { return b.page?.loaded ?? [] },
    }
    // Downloads under way when sealed off: their names, until they are done.
    const downloadNames = new Map()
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
    /** A step for the browser itself, or with `to` for a page. */
    const call = (method, params = {}, to = null) => new Promise((resolve, reject) => {
        if (closed) return reject(new Error('The browser closed.'))
        const id = ++seq
        pending.set(id, { resolve, reject })
        pipe.write(`${JSON.stringify({ id, method, params, ...(to ? { sessionId: to } : {}) })}\0`)
        setTimeout(() => {
            if (pending.delete(id)) reject(new Error(`${method} took too long`))
        }, 30_000)
    })
    const pageOf = (sid) => [...pages.values()].find((p) => p.session === sid)
    /** What a page reports about itself. */
    const heard = (page, method, p) => {
        // Only the page itself loads, not its iframes. A page that changes its address by script
        // (history.pushState, as most web apps do) starts and stops loading without a load event, so
        // the stop ends the wait as well; otherwise every later step would wait the full ten seconds.
        const done = () => {
            page.loading = false
            for (const fn of page.loaded.splice(0)) fn()
        }
        if (method === 'Page.frameStartedLoading') {
            if (!page.main || p.frameId === page.main) page.loading = true
        } else if (method === 'Page.frameStoppedLoading') {
            if (p.frameId === page.main) done()
        } else if (method === 'Page.loadEventFired') done()
        else if (method === 'Page.javascriptDialogOpening') {
            // Without a window a dialog would freeze the page: notices are closed, questions answered with no.
            // On the desktop it stands there for whoever steers; only leaving a page needs no question.
            if (!desk || p.type === 'beforeunload') void call('Page.handleJavaScriptDialog', { accept: p.type === 'alert' || p.type === 'beforeunload' }, page.session).catch(() => {})
            else {
                page.dialog = true
                done()
            }
        } else if (method === 'Page.javascriptDialogClosed') page.dialog = false
    }
    const arrived = (msg) => {
        const p = msg.params ?? {}
        if (msg.method === 'Target.detachedFromTarget') {
            const page = pageOf(p.sessionId)
            if (page) {
                pages.delete(page.target)
                for (const fn of page.loaded.splice(0)) fn()
                if (b.page === page) b.page = [...pages.values()].at(-1) ?? null
                // The last page went away (it crashed or was closed): the next step starts a new browser.
                if (!b.page) gone('The page in the browser closed.')
            } else for (const one of pages.values()) one.subs.delete(p.sessionId)
        } else if (msg.method === 'Target.attachedToTarget') {
            const page = [...pages.values()].find((one) => one.session === msg.sessionId || one.subs.has(msg.sessionId))
            if (page && p.sessionId && p.targetInfo?.type === 'iframe') {
                page.subs.add(p.sessionId)
                void call('Target.setAutoAttach', AUTO_ATTACH, p.sessionId).catch(() => {})
            }
        } else if (msg.method === 'Target.targetCreated') {
            if (desk && p.targetInfo?.type === 'page') void attach(p.targetInfo.targetId).catch(() => {})
        } else if (!msg.sessionId && msg.method === 'Browser.downloadWillBegin') {
            if (downloadNames.size < 1000) downloadNames.set(p.guid, p.suggestedFilename)
        } else if (!msg.sessionId && msg.method === 'Browser.downloadProgress' && ['completed', 'canceled'].includes(p.state)) {
            const name = downloadNames.get(p.guid)
            downloadNames.delete(p.guid)
            if (p.state === 'completed') void deliverDownload(p.guid, name)
            else if (/^[A-Za-z0-9-]{8,64}$/.test(String(p.guid))) void rm(path.join(browserDownloads(), p.guid), { force: true }).catch(() => {})
        } else if (msg.sessionId) {
            const page = pageOf(msg.sessionId)
            if (page) heard(page, msg.method, p)
        }
    }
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
            } else if (msg.method) arrived(msg)
        }
    })
    /** Takes a tab or window into view of the runner; the newest one is the one the next step works on. */
    const attach = async (target) => {
        if (pages.has(target)) return
        const page = { target, session: null, main: null, subs: new Set(), loading: false, loaded: [], dialog: false, lang: null }
        pages.set(target, page)
        try {
            page.session = (await call('Target.attachToTarget', { targetId: target, flatten: true })).sessionId
            const send = (method, params = {}) => call(method, params, page.session)
            await send('Page.enable')
            page.main = (await send('Page.getFrameTree')).frameTree?.frame?.id ?? null
            await send('Target.setAutoAttach', AUTO_ATTACH).catch(() => send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: false, flatten: true }))
            if (!desk) {
                await send('Emulation.setDeviceMetricsOverride', { ...VIEW, deviceScaleFactor: 1, mobile: false })
                // New tabs and windows would be out of sight: they open in this one.
                await send('Page.addScriptToEvaluateOnNewDocument', {
                    source: "window.open = function (u) { if (u) location.href = u; return window }; document.addEventListener('click', function (e) { var a = e.target && e.target.closest && e.target.closest('a[target]'); if (a) a.removeAttribute('target') }, true)",
                })
            }
            b.page = page
        } catch (e) {
            pages.delete(target)
            throw e
        }
    }
    try {
        const { targetInfos = [] } = await call('Target.getTargets')
        await attach(targetInfos.find((t) => t.type === 'page')?.targetId ?? (await call('Target.createTarget', { url: 'about:blank' })).targetId)
        if (desk) await call('Target.setDiscoverTargets', { discover: true, filter: [{ type: 'page' }] })
    } catch (e) {
        stopTree(child)
        throw new Error(closed ? 'The browser stopped right after it started.' : `The browser did not start: ${e.message}`)
    }
    // Downloads land where commands can work with them: sealed off, in the browser's own folder first, then in ~/Downloads.
    await call('Browser.setDownloadBehavior', vaultIsolated
        ? { behavior: 'allowAndName', downloadPath: browserDownloads(), eventsEnabled: true }
        : { behavior: 'allow', downloadPath: browserDownloads() }).catch(() => {})
    b.call = call
    b.send = (method, params = {}) => call(method, params, b.session)
    /** On the desktop the next step belongs to the tab a person sees, whoever opened or chose it. */
    b.follow = async () => {
        if (!desk || pages.size < 2) return
        const seen = await Promise.all([...pages.values()].filter((p) => p.session).map(async (page) => {
            if (page.dialog) return { page, rank: 2 }
            const r = await soon(call('Runtime.evaluate', { expression: 'document.visibilityState === "visible" ? (document.hasFocus() ? 3 : 1) : 0', returnByValue: true }, page.session), 1500)
            return { page, rank: r?.result?.value ?? 0 }
        }))
        const best = seen.sort((x, y) => y.rank - x.rank)[0]
        if (best?.rank && pages.has(best.page.target)) b.page = best.page
    }
    return b
}

async function openBrowser(desk = null) {
    if (browser) return browser
    if (!starting) starting = startBrowser(desk).finally(() => (starting = null))
    browser = await starting
    return browser
}

const LANGS = { de: 'de-DE,de;q=0.9,en;q=0.8', en: 'en-US,en;q=0.9' }

/** Pages answer in the bot's language: a container's Chromium would otherwise always say en-US. */
async function language(b, lang) {
    if (!Object.hasOwn(LANGS, lang) || !b.page || b.page.lang === lang) return
    b.userAgent ??= (await b.call('Browser.getVersion')).userAgent
    await b.send('Emulation.setUserAgentOverride', { userAgent: b.userAgent, acceptLanguage: LANGS[lang] })
    b.page.lang = lang
}

/** Waits for a page load the last step started, briefly. */
async function settle(b, ms) {
    await sleep(ms)
    if (!b.loading) return
    await Promise.race([new Promise((r) => b.loaded.push(r)), sleep(10_000)])
    await sleep(300)
}

async function browse(job) {
    if (canDesk) return deskStep(job)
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
    } else if (job.action === 'fill') {
        await fillField(b, job)
    } else if (job.action !== 'look') {
        throw new Error(`Unknown browser action ${String(job.action).slice(0, 20)}`)
    }
    await maskFilled(b)
    // Crew Cloud takes up to 1 MB per answer: a very busy page comes back coarser.
    let shot = await send('Page.captureScreenshot', { format: 'jpeg', quality: 60 })
    if (shot.data.length > 700_000) shot = await send('Page.captureScreenshot', { format: 'jpeg', quality: 30 })
    const where = await send('Runtime.evaluate', { expression: 'JSON.stringify({ url: location.href, title: document.title })', returnByValue: true })
    const page = JSON.parse(String(where.result?.value ?? '{}'))
    return { content: pageContent(b, page, text), image: shot.data }
}

/** The address, the title and the text, cleaned of every value from the vault, as [TRESOR:<name>]. */
function pageContent(b, page, text) {
    const used = [...vault.values, ...(b?.filled ?? [])]
    const c = (t) => (used.length ? cleanText(t, used) : t)
    return JSON.stringify({ url: c(String(page.url ?? '')), title: c(String(page.title ?? '').slice(0, 300)), ...(text === undefined ? {} : { text: c(text) }) })
}

/* ---------- the desktop ---------- */

// One screen that bots and people both see and use: a window manager, a bar with programs, the browser and
// LibreOffice. Commands (the user crew) never reach it: the screen asks for a cookie only its two users can
// read, so no command can photograph it or read what a person types into a login. The browser keeps its own
// user; everything else on the screen runs as crew-desk and starts from the fixed list here only.
const DESK_UID = 61001
const DESK_DIR = '/run/crew-desk'
const DESK_HOME = '/tmp/crew-desk-home'
const DESK_TOOLS = ['Xvfb', 'xauth', 'openbox', 'tint2', 'hsetroot', 'xdotool', 'xclip', 'import', 'soffice']
const canDesk = vaultIsolated && process.platform === 'linux' && existsSync('/etc/chromium/policies/managed/crew.json') && DESK_TOOLS.every((t) => existsSync(`/usr/bin/${t}`))
const PROGRAMS = { sheets: '--calc', text: '--writer', slides: '--impress' }
const LAUNCHERS = [
    ['browser', 'Browser', 'chromium'],
    ['sheets', 'LibreOffice Calc', 'libreoffice-calc'],
    ['text', 'LibreOffice Writer', 'libreoffice-writer'],
    ['slides', 'LibreOffice Impress', 'libreoffice-impress'],
]
const X_KEYS = { Enter: 'Return', Tab: 'Tab', Escape: 'Escape', Backspace: 'BackSpace', Delete: 'Delete', Space: 'space', ArrowUp: 'Up', ArrowDown: 'Down', ArrowLeft: 'Left', ArrowRight: 'Right', PageUp: 'Prior', PageDown: 'Next', Home: 'Home', End: 'End' }
/** Shortcuts: in a document, and the smaller set for the browser (nothing that saves or prints a page). */
const COMBO = /^(ctrl|shift|alt|ctrl\+shift)\+([a-z0-9]|Enter|Tab|Delete|Home|End|ArrowUp|ArrowDown|ArrowLeft|ArrowRight|F4)$|^F(2|4|5|9|11)$/
const BROWSER_COMBO = /^(ctrl\+(a|c|f|l|r|t|v|w|x|z|Tab|Home|End)|ctrl\+shift\+(t|Tab)|alt\+Arrow(Left|Right)|shift\+(Tab|Enter|Home|End|Arrow(Up|Down|Left|Right))|F5)$/

let screen = null
let screenStarting = null

/** The promise's answer, or null when it takes longer or fails. */
const soon = (promise, ms) => Promise.race([promise.catch(() => null), sleep(ms).then(() => null)])
const deskUser = (who) => ({ uid: who === 'browser' ? BROWSER_UID : DESK_UID, gid: user.gid })
const screenEnv = (d, who) => ({ DISPLAY: d.display, XAUTHORITY: path.join(DESK_DIR, `auth-${who}`), LANG: d.lang === 'en' ? 'en_US.UTF-8' : 'de_DE.UTF-8', LANGUAGE: d.lang, TZ: process.env.TZ || 'Europe/Berlin' })
const programEnv = (d) => ({ PATH: '/usr/local/bin:/usr/bin:/bin', HOME: DESK_HOME, SAL_USE_VCLPLUGIN: 'gtk3', NO_AT_BRIDGE: '1', XDG_RUNTIME_DIR: DESK_HOME, ...screenEnv(d, 'desk') })

/** A short program on the screen, as the browser's user; resolves with its output, never rejects. */
function onScreen(d, cmd, args, input) {
    return new Promise((resolve) => {
        const child = execFile(cmd, args, { ...deskUser('browser'), cwd: '/', env: { PATH: '/usr/bin:/bin', HOME: '/nonexistent', ...screenEnv(d, 'browser') }, timeout: 10_000, maxBuffer: 16 * 1024 * 1024, encoding: 'buffer' }, (e, out) => resolve({ ok: !e, out }))
        child.stdin?.on('error', () => {})
        child.stdin?.end(input ?? '')
    })
}
const xdo = (d, ...args) => onScreen(d, 'xdotool', args.map(String))

function stopDesk() {
    const d = screen
    screen = null
    if (!d) return
    for (const c of d.children) stopTree(c)
}

const openboxConfig = `<?xml version="1.0"?><openbox_config xmlns="http://openbox.org/3.4/rc">
<focus><focusNew>yes</focusNew><followMouse>no</followMouse></focus><placement><policy>Smart</policy><center>yes</center></placement>
<theme><name>Crew</name><titleLayout>NLIMC</titleLayout><font place="ActiveWindow"><name>Inter</name><size>10</size></font><font place="InactiveWindow"><name>Inter</name><size>10</size></font></theme>
<desktops><number>1</number></desktops><keyboard><keybind key="A-F4"><action name="Close"/></keybind></keyboard>
<mouse><context name="Titlebar"><mousebind button="Left" action="Drag"><action name="Move"/></mousebind><mousebind button="Left" action="DoubleClick"><action name="ToggleMaximize"/></mousebind></context>
<context name="Titlebar Top Right Bottom Left TLCorner TRCorner BRCorner BLCorner"><mousebind button="Left" action="Press"><action name="Focus"/><action name="Raise"/></mousebind></context>
<context name="Top"><mousebind button="Left" action="Drag"><action name="Resize"><edge>top</edge></action></mousebind></context><context name="Bottom"><mousebind button="Left" action="Drag"><action name="Resize"><edge>bottom</edge></action></mousebind></context>
<context name="Left"><mousebind button="Left" action="Drag"><action name="Resize"><edge>left</edge></action></mousebind></context><context name="Right"><mousebind button="Left" action="Drag"><action name="Resize"><edge>right</edge></action></mousebind></context>
<context name="TLCorner TRCorner BRCorner BLCorner"><mousebind button="Left" action="Drag"><action name="Resize"/></mousebind></context>
<context name="Client"><mousebind button="Left" action="Press"><action name="Focus"/><action name="Raise"/></mousebind></context>
<context name="Iconify"><mousebind button="Left" action="Click"><action name="Iconify"/></mousebind></context><context name="Maximize"><mousebind button="Left" action="Click"><action name="ToggleMaximize"/></mousebind></context><context name="Close"><mousebind button="Left" action="Click"><action name="Close"/></mousebind></context></mouse>
<applications><application type="normal"><maximized>yes</maximized></application></applications></openbox_config>`

const barConfig = `rounded = 0
border_width = 0
background_color = #10161d 100
border_color = #10161d 0
rounded = 6
border_width = 0
background_color = #ffffff 18
border_color = #ffffff 0
rounded = 6
border_width = 0
background_color = #ffffff 7
border_color = #ffffff 0
panel_items = LTC
panel_size = 100% 40
panel_position = bottom center horizontal
panel_background_id = 1
panel_padding = 6 5 8
wm_menu = 0
panel_layer = normal
strut_policy = follow_size
font_shadow = 0
launcher_padding = 2 0 6
launcher_icon_size = 26
launcher_icon_theme = hicolor
launcher_icon_theme_override = 0
launcher_tooltip = 1
startup_notifications = 0
${LAUNCHERS.map(([id]) => `launcher_item_app = ${DESK_DIR}/${id}.desktop`).join('\n')}
taskbar_mode = single_desktop
taskbar_padding = 4 0 4
taskbar_name = 0
task_icon = 1
task_text = 1
task_centered = 0
task_maximum_size = 220 30
task_padding = 8 3 6
task_font = Inter 9
task_font_color = #ffffff 75
task_active_font_color = #ffffff 100
task_background_id = 3
task_active_background_id = 2
mouse_left = toggle_iconify
mouse_middle = none
mouse_right = none
time1_format = %H:%M
time1_font = Inter Medium 10
clock_font_color = #ffffff 90
clock_padding = 8 0
clock_lclick_command =
clock_rclick_command =
tooltip_show_timeout = 0.6
tooltip_background_id = 1
tooltip_font_color = #ffffff 100
tooltip_font = Inter 9
tooltip_padding = 8 6
`

/** A root-owned folder in a place everybody may write to; whatever stood there before goes. */
async function rootFolder(dir, mode, uid = 0) {
    const st = await lstat(dir).catch(() => null)
    if (st && (!st.isDirectory() || st.uid !== uid)) await rm(dir, { recursive: true, force: true })
    await mkdir(dir, { recursive: true })
    await lchown(dir, uid, uid ? user.gid : 0)
    await chmod(dir, mode)
}

async function startDesk(lang) {
    await rootFolder(DESK_DIR, 0o755)
    await rootFolder('/tmp/.X11-unix', 0o1777)
    await rootFolder(DESK_HOME, 0o700, DESK_UID)
    // Another number each time: a command cannot wait at the address of the next screen.
    const n = 100 + (randomBytes(2).readUInt16BE() % 30_000)
    const d = { display: `:${n}`, lang: lang === 'en' ? 'en' : 'de', children: [], used: Date.now() }
    const cookie = randomBytes(16).toString('hex')
    for (const who of ['browser', 'desk']) {
        const file = path.join(DESK_DIR, `auth-${who}`)
        await rm(file, { force: true })
        await writeFile(file, '', { mode: 0o600 })
        // Through its input: a command line can be read by everybody on this computer.
        await new Promise((resolve, reject) => {
            const x = execFile('xauth', ['-q', '-f', file], { timeout: 10_000 }, (e) => (e ? reject(new Error('The screen could not be prepared.')) : resolve()))
            x.stdin.end(`add ${d.display} . ${cookie}\n`)
        })
        await lchown(file, deskUser(who).uid, user.gid)
        await chmod(file, 0o400)
    }
    const put = async (name, text) => {
        await rm(path.join(DESK_DIR, name), { force: true })
        await writeFile(path.join(DESK_DIR, name), text, { mode: 0o644 })
    }
    await put('openbox.xml', openboxConfig)
    await put('bar', barConfig)
    // A button only says which program is wanted; the runner starts it (see openProgram).
    for (const [id, name, icon] of LAUNCHERS) await put(`${id}.desktop`, `[Desktop Entry]\nType=Application\nName=${name}\nIcon=${icon}\nExec=echo crew-open:${id}\n`)
    const start = (cmd, args, opts) => {
        const child = spawn(cmd, args, { cwd: '/', detached: true, ...opts })
        child.on('error', () => {})
        d.children.push(child)
        return child
    }
    const x = start('Xvfb', [d.display, '-screen', '0', `${VIEW.width}x${VIEW.height}x24`, '-nolisten', 'tcp', '-noreset', '-displayfd', '3', '-auth', path.join(DESK_DIR, 'auth-browser')],
        { ...deskUser('browser'), env: { PATH: '/usr/bin:/bin' }, stdio: ['ignore', 'ignore', 'ignore', 'pipe'] })
    const up = await Promise.race([new Promise((r) => x.stdio[3].once('data', () => r(true))), new Promise((r) => x.once('exit', () => r(false))), sleep(15_000).then(() => false)])
    if (!up) {
        for (const c of d.children) stopTree(c)
        throw new Error('The screen of this computer did not start.')
    }
    x.on('exit', () => {
        if (screen !== d) return
        closeBrowser()
        stopDesk()
    })
    const env = programEnv(d)
    start('openbox', ['--config-file', path.join(DESK_DIR, 'openbox.xml')], { ...deskUser('desk'), env, stdio: 'ignore' })
    await onScreen(d, 'hsetroot', ['-cover', '/usr/share/crew-wallpaper.png'])
    const bar = start('tint2', ['-c', path.join(DESK_DIR, 'bar')], { ...deskUser('desk'), env, stdio: ['ignore', 'pipe', 'ignore'] })
    bar.stdout.setEncoding('utf8')
    bar.stdout.on('data', (t) => {
        for (const [, id] of t.matchAll(/^crew-open:([a-z]+)$/gm)) void openProgram(d, id).catch(() => {})
    })
    // Files made before the desktop came belong to commands alone; its programs save into the same folders.
    void asCommands(['find', '.', '-mindepth', '1', '-name', '.*', '-prune', '-o', '-user', runAs, '(', '-type', 'd', '-o', '-type', 'f', ')', '!', '-perm', '-g+w', '-exec', 'chmod', 'g+w', '{}', '+'])
    for (let i = 0; i < 40 && !(await xdo(d, 'search', '--onlyvisible', '--class', 'tint2')).ok; i++) await sleep(100)
    await sleep(300)
    return d
}

async function openDesk(lang) {
    if (screen) return screen
    if (!screenStarting) screenStarting = startDesk(lang).then((d) => (screen = d)).finally(() => (screenStarting = null))
    return screenStarting
}

const toFront = async (d, b) => {
    await b.send('Page.bringToFront').catch(() => {})
    await xdo(d, 'search', '--onlyvisible', '--class', 'chromium', 'windowactivate')
}

/** Opens one of the desktop's programs, with a file from the working folder if one is named. */
async function openProgram(d, id, file) {
    if (id === 'browser') {
        const b = await openBrowser(d)
        await toFront(d, b)
        return
    }
    if (!Object.hasOwn(PROGRAMS, id)) throw new Error(`Unknown program ${String(id).slice(0, 20)}`)
    let target = null
    if (file) {
        target = await inside(String(file))
        if (!(await stat(target).catch(() => null))?.isFile()) throw new Error(`${String(file).slice(0, 200)} does not exist.`)
    }
    const before = (await xdo(d, 'search', '--onlyvisible', '--class', 'libreoffice')).out.toString()
    const child = spawn('soffice', ['--nologo', '--norestore', '--nofirststartwizard', ...(target ? [target] : [PROGRAMS[id]])], { ...deskUser('desk'), cwd: workdir, env: programEnv(d), stdio: 'ignore', detached: true })
    child.on('error', () => {})
    d.children.push(child)
    child.on('exit', () => (d.children = d.children.filter((c) => c !== child)))
    for (let i = 0; i < 80; i++) {
        await sleep(250)
        if ((await xdo(d, 'search', '--onlyvisible', '--class', 'libreoffice')).out.toString() !== before) break
    }
    await sleep(1200)
}

/** Whether the window that has the keyboard is the browser's. */
async function browserInFront(d) {
    if (!browser?.desk) return false
    const pid = Number((await xdo(d, 'getactivewindow', 'getwindowpid')).out.toString().trim())
    return !pid ? null : pid === browser.child.pid
}

/** A value the vault filled in never rests in the clipboard: from there it could be pasted where it is readable. */
async function sweepClipboard(d) {
    const values = [...vault.values, ...(browser?.filled ?? [])].map((x) => x.value).filter((v) => typeof v === 'string' && v.length >= 4)
    if (!values.length) return
    for (const which of ['clipboard', 'primary']) {
        const r = await soon(onScreen(d, 'xclip', ['-o', '-selection', which]), 1500)
        const text = r?.out?.toString('utf8') ?? ''
        if (text && values.some((v) => text.includes(v))) await copy(d, which, '')
    }
}

/** Puts text into the clipboard. xclip stays behind to hand it out and ends when the next copy comes. */
function copy(d, which, text) {
    return new Promise((resolve) => {
        const c = spawn('xclip', ['-i', '-selection', which], { ...deskUser('browser'), cwd: '/', env: { PATH: '/usr/bin:/bin', ...screenEnv(d, 'browser') }, stdio: ['pipe', 'ignore', 'ignore'] })
        c.on('error', resolve)
        c.on('exit', resolve)
        c.stdin.on('error', () => {})
        c.stdin.end(text)
    })
}

/** Types where the keyboard is: into the page directly, elsewhere as keys, and what has no key through the clipboard. */
async function typeOn(d, text) {
    const b = browser
    if (b && !b.page?.dialog && (await browserInFront(d))) {
        const r = await soon(b.send('Runtime.evaluate', { expression: 'document.hasFocus()', returnByValue: true }), 1500)
        if (r?.result?.value) return void (await b.send('Input.insertText', { text }))
    }
    if (text.length <= 400 && /^[\x20-\x7e\n\t]*$/.test(text)) return void (await onScreen(d, 'xdotool', ['type', '--clearmodifiers', '--delay', '6', '--file', '-'], text))
    await copy(d, 'clipboard', text)
    await xdo(d, 'key', '--clearmodifiers', 'ctrl+v')
    await sleep(250)
    await copy(d, 'clipboard', '')
}

/** Waits until a page has its text. The very first one can report the end of the empty page before it as its own. */
async function written(b) {
    for (let i = 0; i < 15 && b?.page && !b.page.dialog; i++) {
        const r = await soon(b.send('Runtime.evaluate', { expression: 'document.readyState', returnByValue: true }), 1500)
        if (r?.result?.value && r.result.value !== 'loading') return
        await sleep(200)
    }
}

/** One step on the desktop; its picture is the whole screen, for the bot as for the people. */
async function deskStep(job) {
    const d = await openDesk(job.lang)
    d.used = Date.now()
    const action = String(job.action)
    const at = (v, max) => Math.max(0, Math.min(max - 1, Math.round(Number(v) || 0)))
    const x = at(job.x, VIEW.width)
    const y = at(job.y, VIEW.height)
    let text
    const web = ['open', 'back', 'read', 'fill'].includes(action)
    if (web && !browser) await openProgram(d, 'browser')
    let b = browser
    if (b) {
        clearTimeout(b.idle)
        b.idle = setTimeout(closeBrowser, BROWSER_IDLE_MS)
        await b.follow()
        if (job.lang && !b.page?.dialog) await soon(language(b, job.lang), 3000)
    }
    await sweepClipboard(d)
    /** While a filled value stands in a page, nothing may carry it out of its field. */
    const guard = async (what) => {
        if (b?.filled.length && (await browserInFront(d)) !== false) throw new Error(`${what} is not possible in the browser after a value from the vault was filled in.`)
    }
    const press = async (combo) => xdo(d, 'key', '--clearmodifiers', combo.split('+').map((k) => X_KEYS[k] ?? k).join('+'))
    let wait = 500
    if (action === 'open') {
        let u = String(job.url ?? '').trim()
        if (!/^[a-z][a-z0-9+.-]*:/i.test(u)) u = `https://${u}`
        if (!/^https?:\/\//i.test(u)) throw new Error('The browser opens http and https addresses only.')
        await toFront(d, b)
        b.loading = true
        const r = await b.send('Page.navigate', { url: u })
        if (r.errorText) {
            b.loading = false
            throw new Error(`${u} did not open: ${r.errorText}`)
        }
        wait = 300
    } else if (['click', 'double_click', 'right_click'].includes(action)) {
        if (action === 'right_click') await guard('A right click')
        await xdo(d, 'mousemove', x, y, 'click', ...(action === 'double_click' ? ['--repeat', 2, '--delay', 90] : []), action === 'right_click' ? 3 : 1)
    } else if (action === 'drag') {
        await guard('Dragging')
        const tx = at(job.toX, VIEW.width)
        const ty = at(job.toY, VIEW.height)
        await xdo(d, 'mousemove', x, y, 'mousedown', 1)
        for (let i = 1; i <= 8; i++) {
            await xdo(d, 'mousemove', Math.round(x + ((tx - x) * i) / 8), Math.round(y + ((ty - y) * i) / 8))
            await sleep(25)
        }
        await xdo(d, 'mouseup', 1)
    } else if (action === 'type') {
        await typeOn(d, String(job.text ?? ''))
        wait = 300
    } else if (action === 'key') {
        const key = String(job.key)
        if (!Object.hasOwn(X_KEYS, key)) {
            if (!COMBO.test(key)) throw new Error(`Unknown key ${key.slice(0, 20)}`)
            if ((await browserInFront(d)) !== false && b && !BROWSER_COMBO.test(key)) throw new Error(`${key} does not work in the browser.`)
        }
        await press(key)
    } else if (action === 'scroll') {
        const dy = Math.max(-5000, Math.min(5000, Number(job.dy) || 600))
        const place = job.x === undefined || job.y === undefined ? [VIEW.width / 2, VIEW.height / 2] : [x, y]
        await xdo(d, 'mousemove', ...place, 'click', '--repeat', Math.max(1, Math.round(Math.abs(dy) / 100)), '--delay', 12, dy < 0 ? 4 : 5)
    } else if (action === 'back') {
        await toFront(d, b)
        const h = await b.send('Page.getNavigationHistory')
        if (h.currentIndex > 0) {
            b.loading = true
            await b.send('Page.navigateToHistoryEntry', { entryId: h.entries[h.currentIndex - 1].id })
        }
    } else if (action === 'read') {
        await toFront(d, b)
        await written(b)
        const r = b.page.dialog ? null : await b.send('Runtime.evaluate', { expression: 'document.body ? document.body.innerText : ""', returnByValue: true })
        text = String(r?.result?.value ?? '').slice(0, 100_000)
        wait = 100
    } else if (action === 'fill') {
        await toFront(d, b)
        await fillField(b, job)
        wait = 200
    } else if (action === 'start') {
        await openProgram(d, String(job.program), job.file)
        b = browser
    } else if (action === 'look') wait = 0
    else throw new Error(`Unknown action ${action.slice(0, 20)}`)
    if (browser?.page) await settle(browser, wait)
    else await sleep(wait)
    if (action === 'open' || action === 'back') await written(browser)
    if (action !== 'look') await sweepClipboard(d)
    return deskAnswer(d, text)
}

/** The screen as it is now, and what stands in front: the page's address and title, or the window's name. */
async function deskAnswer(d, text) {
    const b = browser
    if (b) {
        await b.follow()
        if (b.filled.length && !b.page?.dialog) {
            await soon(maskFilled(b), 3000)
            // The mask counts once it is painted: the picture is of the screen, not of the page.
            await soon(b.send('Runtime.evaluate', { expression: 'new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(() => r(1))))', awaitPromise: true }), 600)
            await sleep(60)
        }
    }
    const shoot = async (quality) => (await onScreen(d, 'import', ['-silent', '-window', 'root', '-quality', String(quality), 'jpeg:-'])).out.toString('base64')
    let image = await shoot(72)
    if (image.length > 700_000) image = await shoot(40)
    if (!image) throw new Error('The screen sent no picture.')
    let page = { url: '', title: '' }
    const front = b ? await browserInFront(d) : false
    if (b?.page && front !== false) {
        const info = (await soon(b.call('Target.getTargetInfo', { targetId: b.page.target }), 2000))?.targetInfo
        if (info) page = { url: info.url === 'about:blank' ? '' : info.url, title: info.title === 'about:blank' ? '' : info.title }
    } else page.title = (await xdo(d, 'getactivewindow', 'getwindowname')).out.toString().trim()
    return { content: pageContent(b, page, text), image }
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
            result = { content: await readForBot(job.path) }
        } else if (job.type === 'write') {
            await writeForBot(job.path, job.content)
            result = { exitCode: 0 }
        } else {
            result = { error: `unknown job ${job.type}` }
        }
    } catch (e) {
        result = { error: String(e.message ?? e).slice(0, 2000) }
    }
    // Nothing goes back to Crew Cloud with a value from the vault in it.
    if (typeof result.content === 'string') result.content = clean(result.content)
    if (typeof result.error === 'string') result.error = clean(result.error)
    await post(`/runner/jobs/${job.id}/done`, result)
}

async function main() {
    await mkdir(workdir, { recursive: true })
    await startVault()
    const info = { version: VERSION, os: process.platform, arch: process.arch, hostname: os.hostname().slice(0, 120), cpus: os.cpus().length, memoryGb: Math.round(os.totalmem() / 2 ** 30), docker: inDocker }
    // Where the app seals vault entries for this computer: only the public half of the key leaves it.
    if (canDesk) info.desktop = true
    if (vault.ready) info.vault = { publicKey: vault.publicRaw.toString('base64url'), keyId: vault.keyId }
    for (let i = 0; ; i++) {
        const res = await post('/runner/hello', info)
        if (res?.ok) {
            const me = await res.json()
            vault.computerId = typeof me.computerId === 'string' ? me.computerId : ''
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
        if (update.ready && running === 0 && !browser && !starting && !(screen && Date.now() - screen.used < 30 * 60_000)) {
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
