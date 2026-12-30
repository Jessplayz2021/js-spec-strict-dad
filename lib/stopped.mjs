// The emergency stop's marker (js-spec-idm#4, R3). The stop on Jess's PC writes it, first of all, and
// only the restart at the PC takes it away. While it's there Strict Dad picks up no reviews, signs
// nothing, writes nothing to GitHub or Forge, and does nothing its page asks. Looking still works.
//
// It fails safe: only "that file certainly isn't there" counts as running. Its place is fixed, and
// it's looked at afresh every time. js-spec-idm/lib/stopped.mjs and js-spec-hub/lib/stopped.mjs read
// the same file by the same rule: change them together.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { WriteRefused } from './writeguard.mjs';

export const STOPPED_REASON = 'js-spec-stopped';
export const STOPPED_MESSAGE = 'JS Spec is stopped, so Strict Dad reviews and signs nothing. Restart it at the PC: Start menu, "JS Spec restart after a stop".';

/** ~/.jsspec/emergency/STOPPED.json, the same place emergency/stop.ps1 uses. The home folder comes from the operating system, not from HOME or USERPROFILE. */
export const stopFile = (home = os.userInfo().homedir) => path.join(home, '.jsspec', 'emergency', 'STOPPED.json');

/**
 * "Not found" is only believed when the nearest thing above it that exists is a folder. Windows says
 * "not found" too when a file sits where one of the folders should be.
 */
function reallyMissing(file) {
  for (let dir = path.dirname(file); ; dir = path.dirname(dir)) {
    try { return fs.statSync(dir).isDirectory(); } catch (err) {
      if (err.code !== 'ENOENT' || dir === path.dirname(dir)) return false;
      try { fs.lstatSync(dir); return false; } catch { /* not there either: look one up */ } // a link to nowhere is there
    }
  }
}

/** -> null (running), or { since } (stopped; since: when, or null if the marker doesn't say). Never throws. */
export function readStop(file) {
  try {
    fs.lstatSync(file);
  } catch (err) {
    return err.code === 'ENOENT' && reallyMissing(file) ? null : { since: null };
  }
  try {
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (data !== null && typeof data === 'object' && !Array.isArray(data) && typeof data.stoppedAt === 'string') {
      const date = new Date(data.stoppedAt);
      if (!Number.isNaN(date.getTime()) && date.toISOString() === data.stoppedAt) return { since: data.stoppedAt };
    }
  } catch { /* it's there, whatever it says */ }
  return { since: null };
}

/** True when stopped, or when it can't be told. A missing `stopped` (tests, the demo) means running. */
export function isStopped(stopped) {
  if (typeof stopped !== 'function') return false;
  try { return Boolean(stopped()); } catch { return true; }
}

/** Throws while stopped. The check before every write and every signature. */
export function refuseWhileStopped(stopped) {
  if (isStopped(stopped)) throw Object.assign(new WriteRefused(STOPPED_MESSAGE), { reason: STOPPED_REASON });
}
