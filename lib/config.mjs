// config.json (git-ignored; copy config.example.json). Every field is optional; anything
// missing or wrong falls back to the default, so a typo can't switch a safety limit off.

import fs from 'node:fs';
import { DEFAULT_GH_USER, isGhUser } from './token.mjs';

export const DEFAULTS = Object.freeze({
  owner: 'Jessplayz2021',
  // The GitHub account Strict Dad signs in as and posts its statuses as: its token only
  // (`gh auth token --user`), never whichever account is active in gh.
  ghUser: DEFAULT_GH_USER,
  repos: [], // empty = every js-spec-* repo you own, plus JSspec-portfolio
  skipRepos: ['js-spec-ideas'], // the public intake repo: no code, PRs from strangers
  pollSeconds: 120,
  dailyCap: 20,
  maxDiffKB: 300,
  timeoutMinutes: 15,
  perRepoDailyCap: 8,
  // How many PRs are reviewed side by side (js-spec-idm#83). Each review is still one independent
  // run on one PR. 1 = one at a time, as before; at most MAX_CONCURRENCY.
  concurrency: 1,
  missingCiMinutes: 20,
  // While GitHub Actions itself is down (the hub's GitHub status light, js-spec-idm#85), a missing
  // run is waited for up to this many hours from when it was first seen, instead of failing after
  // missingCiMinutes. 0 = never wait longer. 0..MAX_OUTAGE_WAIT_HOURS; anything else is 6.
  outageWaitHours: 6,
  trustedPipelineFile: '', // empty = %USERPROFILE%\.jsspec\trusted-pipeline.json (the ONLY source of trusted pipeline SHAs)
  reviewDrafts: false,
  claudePath: '', // absolute path to claude.exe; empty = newest VS Code extension
  model: '', // empty = the CLI's default
  effort: '',
  agentLogins: [],
  agentLabels: ['agent: loki', 'agent: claude'],
  agentBranchPrefixes: ['loki/', 'claude/', 'agent/', 'bot/', 'codex/'],
});

export const MAX_CONCURRENCY = 3;
export const MAX_OUTAGE_WAIT_HOURS = 24;
/** 1..3: above 3 is 3 (the PC's CPU and RAM, GitHub's API budget); anything that isn't a whole number from 1 up is 1. */
export const concurrencyOf = (v) => (Number.isInteger(v) && v >= 1 ? Math.min(v, MAX_CONCURRENCY) : DEFAULTS.concurrency);

const REPO_NAME = /^(?:js-spec-[A-Za-z0-9._-]{1,90}|JSspec-portfolio)$/;
const int = (v, d, lo, hi) => (Number.isInteger(v) && v >= lo && v <= hi ? v : d);
const strList = (v, d, re, max = 100) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string' && re.test(x)).slice(0, max) : d);

export function normalizeConfig(raw) {
  const c = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  return Object.freeze({
    owner: DEFAULTS.owner, // fixed: the write guard only allows this owner anyway
    ghUser: isGhUser(c.ghUser) ? c.ghUser : DEFAULTS.ghUser,
    repos: strList(c.repos, DEFAULTS.repos, REPO_NAME),
    skipRepos: strList(c.skipRepos, DEFAULTS.skipRepos, REPO_NAME),
    pollSeconds: int(c.pollSeconds, DEFAULTS.pollSeconds, 30, 3600),
    dailyCap: int(c.dailyCap, DEFAULTS.dailyCap, 0, 200),
    maxDiffKB: int(c.maxDiffKB, DEFAULTS.maxDiffKB, 10, 2000),
    timeoutMinutes: int(c.timeoutMinutes, DEFAULTS.timeoutMinutes, 1, 60),
    perRepoDailyCap: int(c.perRepoDailyCap, DEFAULTS.perRepoDailyCap, 0, 200),
    concurrency: concurrencyOf(c.concurrency),
    missingCiMinutes: int(c.missingCiMinutes, DEFAULTS.missingCiMinutes, 1, 24 * 60),
    outageWaitHours: int(c.outageWaitHours, DEFAULTS.outageWaitHours, 0, MAX_OUTAGE_WAIT_HOURS),
    trustedPipelineFile: typeof c.trustedPipelineFile === 'string' ? c.trustedPipelineFile.trim() : '',
    reviewDrafts: c.reviewDrafts === true,
    claudePath: typeof c.claudePath === 'string' ? c.claudePath.trim() : '',
    model: typeof c.model === 'string' && /^[A-Za-z0-9._[\]-]{0,60}$/.test(c.model) ? c.model : '',
    effort: typeof c.effort === 'string' && /^(?:|low|medium|high|xhigh|max)$/.test(c.effort) ? c.effort : '',
    agentLogins: strList(c.agentLogins, DEFAULTS.agentLogins, /^[A-Za-z0-9-[\]]{1,60}$/),
    agentLabels: strList(c.agentLabels, DEFAULTS.agentLabels, /^.{1,50}$/),
    agentBranchPrefixes: strList(c.agentBranchPrefixes, DEFAULTS.agentBranchPrefixes, /^[A-Za-z0-9._/-]{1,40}$/),
  });
}

export function loadConfig(file) {
  try {
    const raw = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^﻿/, ''));
    const config = normalizeConfig(raw);
    // A ghUser that isn't a GitHub login is said out loud: it falls back to the default account.
    const badUser = raw && typeof raw === 'object' && raw.ghUser !== undefined && !isGhUser(raw.ghUser);
    return { config, exists: true, ...(badUser ? { problem: `config.json: "ghUser" isn't a GitHub login; signing in as ${config.ghUser}.` } : {}) };
  } catch (err) {
    return { config: normalizeConfig({}), exists: false, problem: err.code === 'ENOENT' ? '' : `config.json couldn't be read (${err.message}); using the defaults.` };
  }
}
