// config.json (git-ignored; copy config.example.json). Every field is optional; anything
// missing or wrong falls back to the default, so a typo can't switch a safety limit off.

import fs from 'node:fs';
import path from 'node:path';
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
  // Dual reviewer (js-spec-idm#102). markerVersion 3 = today's behaviour: v3 markers, Claude alone,
  // Codex forced off. 4 = v4 markers, the routing rule below, and Codex when it's enabled.
  // 5 (js-spec-idm#134) = everything 4 does, and the marker also signs each reviewer's critical,
  // high and needs-Jess counts and whether Strict Dad forced the fail. Only which marker is WRITTEN
  // changes: /api/verify and the ledger accept v3, v4 and v5 whatever this is. Turn 5 on only after
  // IDM accepts v5 (README, "Marker v5"): an IDM that doesn't know v5 refuses every PR it's on.
  markerVersion: 3,
  // The top-level model/effort above stay Claude's settings; reviewers.claude.model/effort win when set.
  reviewers: Object.freeze({
    claude: Object.freeze({ enabled: true, model: '', effort: '' }),
    codex: Object.freeze({ enabled: false, model: '', effort: '' }),
  }),
  // Who built a PR, from its author's GitHub login (lowercase) -> 'claude' | 'codex'. Anyone else
  // (Jess) is reviewed by Claude, with Codex only as the fallback when Claude couldn't start.
  builderLogins: Object.freeze({ 'jsspec-agent': 'claude' }),
  codexDailyCap: 20, // Codex runs a day, counted apart from dailyCap (Claude runs)
  chatDailyCap: 40, // questions a day in the page's chat (lib/chat.mjs), counted apart from reviews; 0 turns it off
  codexPath: '', // absolute path to codex.exe; empty = newest openai.chatgpt VS Code extension
  // The Codex CLI's own home for the reviewer (absolute; Jess logs in there once). Never the normal
  // %USERPROFILE%\.codex: Codex loads <CODEX_HOME>\AGENTS.md into every prompt, and nothing else
  // turns that off. Empty = Codex can't run.
  codexHome: '',
  // F5 (js-spec-idm#174): Forge, the Forgejo on this PC. OFF unless Jess fills in all three. A repo
  // counts as on Forge only when it is listed in `repos` by Jess; for it, Forge CI is checked the
  // Forge way (checks/forge-ci.mjs). Nothing here changes how a GitHub repo is checked.
  // postStatus (F5-b): also set the strict-dad/ai-review status on Forge. Off unless exactly true:
  // it needs Write on the repo, which the jsspec-strict-dad account doesn't have (F5 design).
  forge: Object.freeze({ url: '', repos: Object.freeze([]), tokenFile: '', postStatus: false }),
});

export const MAX_CONCURRENCY = 3;
export const MAX_OUTAGE_WAIT_HOURS = 24;
/** 1..3: above 3 is 3 (the PC's CPU and RAM, GitHub's API budget); anything that isn't a whole number from 1 up is 1. */
export const concurrencyOf = (v) => (Number.isInteger(v) && v >= 1 ? Math.min(v, MAX_CONCURRENCY) : DEFAULTS.concurrency);

const REPO_NAME = /^(?:js-spec-[A-Za-z0-9._-]{1,90}|JSspec-portfolio)$/;
const int = (v, d, lo, hi) => (Number.isInteger(v) && v >= lo && v <= hi ? v : d);
const strList = (v, d, re, max = 100) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string' && re.test(x)).slice(0, max) : d);

const isObj = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const FORGE_URL = /^http:\/\/127\.0\.0\.1:([1-9]\d{0,4})$/;

/**
 * The Forge block. url: exactly http://127.0.0.1:<port>; repos: repo names (no owner), at most 50;
 * tokenFile: an absolute path; postStatus: true or left out (anything else is off). Anything wrong
 * switches Forge OFF entirely, with a warning: a typo must never turn a repo's checks into
 * something else. -> { forge, warning? }
 */
export function normalizeForge(v) {
  const off = DEFAULTS.forge;
  if (v === undefined) return { forge: off };
  const bad = (why) => ({ forge: off, warning: `config.json: "forge" ${why}; Forge is off.` });
  if (!isObj(v)) return bad('isn\'t an object');
  const m = typeof v.url === 'string' ? FORGE_URL.exec(v.url) : null;
  if (!m || Number(m[1]) > 65535) return bad('needs "url" exactly like http://127.0.0.1:4210');
  if (!Array.isArray(v.repos) || v.repos.length > 50 || !v.repos.every((r) => typeof r === 'string' && REPO_NAME.test(r))) return bad('needs "repos": a list of JS Spec repo names');
  const tokenFile = absPath(v.tokenFile);
  if (!tokenFile) return bad('needs "tokenFile": an absolute path');
  if (v.postStatus !== undefined && typeof v.postStatus !== 'boolean') return bad('needs "postStatus" to be true or false');
  return { forge: Object.freeze({ url: v.url, repos: Object.freeze([...new Set(v.repos)]), tokenFile, postStatus: v.postStatus === true }) };
}

/** Is this repo on Forge? Only when Jess listed it (exact name) and Forge is set up. */
export const forgeOptedIn = (config, name) => Boolean(config?.forge?.url) && Array.isArray(config.forge.repos) && config.forge.repos.includes(name);
const CLAUDE_MODEL = /^[A-Za-z0-9._[\]-]{0,60}$/;
const CLAUDE_EFFORT = /^(?:|low|medium|high|xhigh|max)$/;
const CODEX_MODEL = /^[A-Za-z0-9._-]{0,60}$/;
const CODEX_EFFORT = /^(?:|minimal|low|medium|high|xhigh)$/;
/** A GitHub login as the API reports user.login: 1-39 letters, digits or dashes, and for a GitHub
 *  App exactly "[bot]" at the end (e.g. jsspec-codex-agent[bot]). For builderLogins and agentLogins. */
export const LOGIN = /^[A-Za-z0-9-]{1,39}(?:\[bot\])?$/;
const absPath = (v) => (typeof v === 'string' && v.trim() && path.isAbsolute(v.trim()) && !/[\r\n\0]/.test(v) ? v.trim() : '');

/**
 * builderLogins: keys are GitHub logins (LOGIN, so an App's "name[bot]" too; lowercased), values exactly "claude" or "codex". Anything
 * invalid makes the WHOLE map the default, with a warning. -> { map, warning? }
 */
export function normalizeBuilderLogins(v) {
  if (v === undefined) return { map: DEFAULTS.builderLogins };
  const bad = (why) => ({ map: DEFAULTS.builderLogins, warning: `config.json: "builderLogins" ${why}; using the default ${JSON.stringify(DEFAULTS.builderLogins)}.` });
  if (!isObj(v)) return bad('isn\'t an object');
  const entries = Object.entries(v);
  if (entries.length > 50) return bad('has too many entries');
  const map = {};
  for (const [k, b] of entries) {
    if (!LOGIN.test(k)) return bad(`has a key that isn't a GitHub login ("${String(k).slice(0, 40)}")`);
    if (b !== 'claude' && b !== 'codex') return bad(`maps ${k} to something other than "claude" or "codex"`);
    const l = k.toLowerCase();
    if (Object.hasOwn(map, l) && map[l] !== b) return bad(`names ${l} twice with different builders`);
    map[l] = b;
  }
  return { map: Object.freeze(map) };
}

/** The reviewers block, with the old top-level model/effort as Claude's. -> { reviewers, warnings } */
function normalizeReviewers(c, markerVersion, codexHome) {
  const warnings = [];
  const r = isObj(c.reviewers) ? c.reviewers : {};
  const rc = isObj(r.claude) ? r.claude : {};
  const rx = isObj(r.codex) ? r.codex : {};
  const pick = (v, re, d) => (typeof v === 'string' && re.test(v) ? v : d);
  const topModel = pick(c.model, CLAUDE_MODEL, '');
  const topEffort = pick(c.effort, CLAUDE_EFFORT, '');
  const claude = Object.freeze({
    enabled: rc.enabled !== false,
    model: pick(rc.model, CLAUDE_MODEL, '') || topModel,
    effort: pick(rc.effort, CLAUDE_EFFORT, '') || topEffort,
  });
  let codexOn = rx.enabled === true;
  if (codexOn && markerVersion < 4) {
    codexOn = false;
    warnings.push('config.json: reviewers.codex.enabled is ignored while markerVersion is 3 (a v3 marker can\'t record a Codex review). Codex stays off.');
  }
  if (codexOn && !codexHome) {
    codexOn = false;
    warnings.push('config.json: reviewers.codex.enabled needs "codexHome" (an absolute path to a Codex home of its own, logged in once). Codex stays off.');
  }
  const codex = Object.freeze({ enabled: codexOn, model: pick(rx.model, CODEX_MODEL, ''), effort: pick(rx.effort, CODEX_EFFORT, '') });
  return { reviewers: Object.freeze({ claude, codex }), warnings };
}

export function normalizeConfig(raw) {
  const c = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const warnings = [];
  const markerVersion = c.markerVersion === 5 ? 5 : c.markerVersion === 4 ? 4 : 3;
  if (c.markerVersion !== undefined && c.markerVersion !== 3 && c.markerVersion !== 4 && c.markerVersion !== 5) warnings.push('config.json: "markerVersion" must be 3, 4 or 5; using 3.');
  const codexHome = absPath(c.codexHome);
  if (c.codexHome !== undefined && c.codexHome !== '' && !codexHome) warnings.push('config.json: "codexHome" must be an absolute path; Codex can\'t run without one.');
  const rev = normalizeReviewers(c, markerVersion, codexHome);
  warnings.push(...rev.warnings);
  const bl = normalizeBuilderLogins(c.builderLogins);
  if (bl.warning) warnings.push(bl.warning);
  const fg = normalizeForge(c.forge);
  if (fg.warning) warnings.push(fg.warning);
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
    agentLogins: strList(c.agentLogins, DEFAULTS.agentLogins, LOGIN),
    agentLabels: strList(c.agentLabels, DEFAULTS.agentLabels, /^.{1,50}$/),
    agentBranchPrefixes: strList(c.agentBranchPrefixes, DEFAULTS.agentBranchPrefixes, /^[A-Za-z0-9._/-]{1,40}$/),
    markerVersion,
    reviewers: rev.reviewers,
    builderLogins: bl.map,
    codexDailyCap: int(c.codexDailyCap, DEFAULTS.codexDailyCap, 0, 200),
    chatDailyCap: int(c.chatDailyCap, DEFAULTS.chatDailyCap, 0, 200),
    codexPath: typeof c.codexPath === 'string' ? c.codexPath.trim() : '',
    codexHome,
    forge: fg.forge,
    warnings: Object.freeze(warnings),
  });
}

export function loadConfig(file) {
  try {
    const raw = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^﻿/, ''));
    const config = normalizeConfig(raw);
    // A ghUser that isn't a GitHub login is said out loud: it falls back to the default account.
    const badUser = raw && typeof raw === 'object' && raw.ghUser !== undefined && !isGhUser(raw.ghUser);
    const problems = [...(badUser ? [`config.json: "ghUser" isn't a GitHub login; signing in as ${config.ghUser}.`] : []), ...config.warnings];
    return { config, exists: true, ...(problems.length ? { problem: problems.join('\n') } : {}) };
  } catch (err) {
    return { config: normalizeConfig({}), exists: false, problem: err.code === 'ENOENT' ? '' : `config.json couldn't be read (${err.message}); using the defaults.` };
  }
}
