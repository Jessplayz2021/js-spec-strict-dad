// Private remote access through Tailscale Serve (tailnet only, never Funnel). The same file is
// copied into every JS Spec app, so they all follow one rule.
//
// Settings: one file shared by every app, read once at startup (restart the app after editing):
//   %USERPROFILE%\.jsspec\remote.json        (env JSSPEC_REMOTE points somewhere else)
//   { "hosts": ["your-pc.your-tailnet.ts.net"], "allowedLogins": ["you@example.com"] }
// If the file is missing or invalid, remote access is OFF and only loopback Hosts work, as before.
//
// Why this is safe: the apps only listen on 127.0.0.1, so the only way in from the phone is
// `tailscale serve`, which forwards https://<tailnet name>:<port>/ to http://127.0.0.1:<port>.
// Serve keeps the browser's Host header and sets Tailscale-User-Login to the tailnet user who
// made the request. It removes any Tailscale-User-* value the client sent itself, and sends no
// identity for Funnel or tagged devices.
//
// But Serve does NOT check the Host: it passes on whatever Host the tailnet client sent, and fills
// in 127.0.0.1:<port> when none was sent. So a loopback Host alone does not prove the request
// came from this PC. What Serve always does is add proxy headers (X-Forwarded-For/-Host/-Proto,
// Tailscale-Headers-Info, and Tailscale-User-* for a signed-in user), even if the client asks
// for them to be dropped. A browser on this PC talking straight to 127.0.0.1 sends none. So:
//   - Host is loopback, no proxy headers   -> allowed as always (this PC).
//   - Host is loopback, with proxy headers -> 421 (someone sent a fake Host through a proxy).
//   - Host is <hosts[i]>:<port>            -> allowed only if Tailscale-User-Login is in
//                                             allowedLogins, otherwise 403 "This app is private."
//   - any other Host                       -> 421, as before (DNS-rebinding guard).

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const REMOTE_OFF = Object.freeze({ enabled: false, hosts: Object.freeze([]), allowedLogins: Object.freeze([]), reason: 'off' });
export const PRIVATE_MESSAGE = 'This app is private.';

const HOSTNAME = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
// A login is one token: no spaces, commas or control characters (a repeated header would be
// joined with ", " and must never match).
const LOGIN = /^[^\s,\x00-\x1f\x7f]{1,320}$/;
// Headers a proxy adds: Tailscale-*, X-Forwarded-* (and a bare X-Forwarded), Forwarded, Via and
// X-Real-IP, in any letter case. Underscore spellings count too: Node keeps "Tailscale_User_Login"
// or "X_Forwarded_For" as headers of their own (Serve passes them straight through), and some
// other software reads them as the dashed names.
const PROXY_HEADER = /^(tailscale[-_]|x[-_]forwarded|forwarded$|via$|x[-_]real[-_]ip$)/i;

/** True when the request shows any sign of having come through a proxy such as Tailscale Serve. */
export function viaProxy(headers) {
  return Object.keys(headers ?? {}).some((name) => PROXY_HEADER.test(name));
}

/** Where the shared settings file lives. */
export function remoteConfigPath(env = process.env) {
  return env.JSSPEC_REMOTE || path.join(os.homedir(), '.jsspec', 'remote.json');
}

/** Checks parsed settings. Anything wrong turns remote access off rather than half on. */
export function parseRemote(raw) {
  const off = (reason) => ({ ...REMOTE_OFF, reason });
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return off('remote.json must be an object.');
  const { hosts, allowedLogins } = raw;
  if (!Array.isArray(hosts) || hosts.length === 0) return off('remote.json needs a non-empty "hosts" list.');
  if (!Array.isArray(allowedLogins) || allowedLogins.length === 0) return off('remote.json needs a non-empty "allowedLogins" list.');
  if (!hosts.every((h) => typeof h === 'string' && HOSTNAME.test(h.toLowerCase()))) {
    return off('every entry in "hosts" must be a plain host name like "pc.tailnet.ts.net" (no port, no scheme).');
  }
  if (!allowedLogins.every((l) => typeof l === 'string' && LOGIN.test(l))) {
    return off('every entry in "allowedLogins" must be a login like "you@example.com".');
  }
  return {
    enabled: true,
    hosts: Object.freeze([...new Set(hosts.map((h) => h.toLowerCase()))]),
    allowedLogins: Object.freeze([...new Set(allowedLogins.map((l) => l.toLowerCase()))]),
    reason: '',
  };
}

/** Reads the settings file. Never throws: a missing or broken file just means "remote off". */
export function loadRemote(file = remoteConfigPath()) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (err) {
    return { ...REMOTE_OFF, file, reason: err.code === 'ENOENT' ? 'not set up' : `couldn't read ${file}: ${err.message}` };
  }
  let raw;
  try {
    raw = JSON.parse(text.replace(/^﻿/, '')); // Notepad and PowerShell like to add a BOM
  } catch (err) {
    return { ...REMOTE_OFF, file, reason: `${file} is not valid JSON: ${err.message}` };
  }
  return { ...parseRemote(raw), file };
}

/**
 * Decides one request. `loopbackOk` is the app's own (unchanged) loopback Host check.
 * Returns { ok: true, remote: false } for loopback with no proxy headers (this PC),
 * { ok: true, remote: true, login } for an allowed tailnet user, or { ok: false, status: 403 | 421 }.
 */
export function remoteGate({ loopbackOk, headers, port, remote }) {
  // A loopback Host only means "this PC" when nothing proxied the request. Through Serve the
  // client picks the Host, so there the tailnet name (checked below) is the only way in.
  if (loopbackOk) return viaProxy(headers) ? { ok: false, status: 421 } : { ok: true, remote: false };
  if (!remote?.enabled) return { ok: false, status: 421 };
  const m = /^([^:]+):(\d+)$/.exec(String(headers?.host ?? '').toLowerCase());
  if (!m || !remote.hosts.includes(m[1]) || m[2] !== String(port)) return { ok: false, status: 421 };
  const login = headers['tailscale-user-login'];
  if (typeof login === 'string' && remote.allowedLogins.includes(login.toLowerCase())) return { ok: true, remote: true, login };
  return { ok: false, status: 403 };
}

/** The https origins this app answers on over the tailnet (for Origin checks and logging). */
export function remoteOrigins(port, remote) {
  return remote?.enabled ? remote.hosts.map((h) => `https://${h}:${port}`) : [];
}

/** One line for the startup banner. */
export function remoteBanner(port, remote) {
  if (remote?.enabled) return `Remote:      ${remoteOrigins(port, remote).join(', ')} (tailnet, ${remote.allowedLogins.length} login${remote.allowedLogins.length === 1 ? '' : 's'})`;
  if (remote?.reason && remote.reason !== 'not set up' && remote.reason !== 'off') return `Remote:      off - ${remote.reason}`;
  return 'Remote:      off';
}
