// JS SPEC // STRICT DAD - status page. No framework, no innerHTML: every bit of text from the
// server goes in with textContent. How a result is marked: marks.js. Light and dark: theme.js.

import { markFor, penned, withoutOldWaits } from './marks.js';

const $ = (sel) => document.querySelector(sel);
const el = (tag, props = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') n.className = v;
    else if (k === 'text') n.textContent = v;
    else n.setAttribute(k, v);
  }
  for (const k of kids) n.append(k);
  return n;
};
const ago = (t) => {
  if (!t) return '-';
  const s = Math.round((Date.now() - t) / 1000);
  if (s < 60) return 'just now'; // no seconds: a list is only redrawn when its words change
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return new Date(t).toLocaleDateString();
};
const short = (sha) => String(sha ?? '').slice(0, 7);
// Forge (F5-b): the Forge on this PC, from the server's state (null while Forge is off).
let forgeUrl = null;
/** A PR link that says which platform the PR is on: Forge PRs are marked "(Forge)". */
const prLink = (repo, number, platform = 'github') => {
  if (platform === 'forge') {
    const text = `${repo} #${number} (Forge)`;
    return forgeUrl ? el('a', { href: `${forgeUrl}/Jessplayz2021/${encodeURIComponent(repo)}/pulls/${Number(number)}`, target: '_blank', rel: 'noopener noreferrer', text }) : el('span', { text });
  }
  const a = el('a', { href: `https://github.com/Jessplayz2021/${encodeURIComponent(repo)}/pull/${Number(number)}`, target: '_blank', rel: 'noopener noreferrer', text: `${repo} #${number}` });
  return a;
};
const platformOf = (x) => (x?.platform === 'forge' ? 'forge' : 'github');

async function post(path, body) {
  const res = await fetch(path, { method: 'POST', headers: { 'X-Strict-Dad': '1', 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  return res.ok;
}

// His marks, drawn by hand. The word next to each one says the same, so these are only for looking at.
const MARKS = {
  tick: ['M9 34C15 38 20 45 23 52C29 34 40 17 54 6', 'M7 31C14 36 18 43 21 50C30 32 38 20 52 10', 'M10 36C15 39 20 44 24 53C28 36 41 15 53 5'],
  cross: ['M10 9C22 22 36 37 51 52M50 7C38 19 22 38 8 53'],
  dash: ['M12 32C22 29 38 30 50 27'],
  question: ['M18 19C20 8 41 6 43 19C44 29 31 29 30 41M30 52L30.5 52.5'],
};
function penMark(kind, n) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 60 60');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  path.setAttribute('d', MARKS[kind][n % MARKS[kind].length]);
  svg.append(path);
  return svg;
}

// The page asks every 3 seconds. A list is only drawn again when it would look different, so a button
// keeps the keyboard's focus and nothing you're about to press moves.
const drawn = new Map();
function draw(sel, key, make) {
  const now = JSON.stringify(key);
  if (drawn.get(sel) === now) return;
  drawn.set(sel, now);
  $(sel).replaceChildren(...make());
}

/** Does what a button asked, then draws its list again whatever happened, so the button never stays greyed out. */
async function thenRedraw(sel, work) {
  try { await work(); } catch { /* he isn't answering: refresh() says so at the top */ } finally { drawn.delete(sel); if (last) render(last); refresh(); }
}

const SHOWN = 8; // verdicts, until "Show older" is pressed
let showAll = false;
let last = null;
let paused = false;

function render(s) {
  last = s;
  paused = s.paused;
  forgeUrl = typeof s.forge?.url === 'string' && /^http:\/\/127\.0\.0\.1:\d{1,5}$/.test(s.forge.url) ? s.forge.url : null;
  const active = s.runningAll ?? (s.running ? [s.running] : []);
  const waiting = s.waiting ?? [];
  const toDo = s.queue.length + waiting.length;
  $('#sub').textContent = `${s.demo ? 'Demo mode: made-up PRs, nothing is sent to GitHub. ' : ''}${s.reviewsToday} of ${s.dailyCap} marked today, ${toDo ? `${toDo} waiting` : 'nothing waiting'}.`;
  $('#pause').textContent = s.paused ? 'Resume' : 'Pause';
  // GitHub's own status (from the hub): a line while it's degraded or down, else empty and hidden.
  const banner = typeof s.github?.banner === 'string' ? s.github.banner : '';
  if ($('#gh-banner').textContent !== banner) $('#gh-banner').textContent = banner;
  const trouble = [
    s.auth.state === 'ok' ? '' : `GitHub: ${s.auth.message || s.auth.state}`,
    s.claude?.error ? `Claude Code: ${s.claude.error}` : '',
    s.claude?.signingKey === false ? 'NO SIGNING KEY, reviews are paused (see the terminal).' : '',
  ].filter(Boolean).join(' ');
  if ($('#trouble').textContent !== trouble) $('#trouble').textContent = trouble;

  const since = active.map((r) => ago(r.startedAt));
  const nothing = s.paused ? 'Paused.' : s.capped ? `Daily cap reached (${s.dailyCap}). The queue waits until tomorrow.` : 'Nothing.';
  draw('#running', [active, since, nothing, forgeUrl], () => (active.length ? active.map((r, i) => el('li', {},
    prLink(r.repo, r.number, platformOf(r)),
    el('p', { class: 'soft', text: `${short(r.sha)}, ${r.step}, started ${since[i]}${r.agent ? ', agent PR' : ''}` }))) : [el('li', { class: 'soft', text: nothing })]));

  draw('#queue', [s.queue, waiting, forgeUrl], () => {
    const rows = s.queue.map((q, i) => {
      // "Review next": order only (the server keeps the concurrency limit and the caps). PC only.
      const next = i > 0 ? el('button', { type: 'button', class: 'act', text: 'Review next', 'aria-label': `Review ${q.repo} #${q.number} next` }) : '';
      if (next) next.addEventListener('click', async () => { next.disabled = true; await thenRedraw('#queue', () => post('/api/queue/next', { repo: q.repo, number: q.number, head: q.sha, base: q.base, platform: platformOf(q) })); });
      return el('li', {}, el('div', {}, prLink(q.repo, q.number, platformOf(q)), el('p', { class: 'soft', text: [q.title, short(q.sha), q.agent ? 'agent PR' : ''].filter(Boolean).join(', ') })), next);
    });
    for (const w of waiting) {
      const [repo, num, head] = String(w.key).split('|');
      rows.push(el('li', {}, el('div', {}, el('span', { class: 'name', text: `${repo} #${num}` }), el('p', { class: 'soft', text: `${short(head)}, waiting: ${w.reason}` }))));
    }
    return rows.length ? rows : [el('li', { class: 'soft', text: 'Nothing.' })];
  });

  const rows = withoutOldWaits(s.recent);
  const shownRows = showAll ? rows : rows.slice(0, SHOWN);
  const times = shownRows.map((r) => ago(r.at));
  draw('#recent', [shownRows, rows.length, times, chatReady, forgeUrl], () => (shownRows.length ? shownRows.map((r, i) => verdictRow(rows, r, i, times[i])) : [el('li', { class: 'mark soft', text: 'No reviews yet.' })]));
  const more = rows.length - SHOWN;
  $('#older').hidden = more <= 0;
  $('#older').textContent = showAll ? 'Show fewer' : `Show ${more} older`;

  const p = s.lastPoll;
  const fg = p?.forge ? (p.forge.error ? ` Forge: ${p.forge.error}` : ` Forge: ${p.forge.repos} repos, ${p.forge.prs} open PRs.`) : '';
  $('#poll-line').textContent = p ? `${p.error ? `Last check ${ago(p.at)}: ${p.error}` : `Last check ${ago(p.at)}: ${p.repos} repos, ${p.prs} open PRs. Checks every ${s.pollSeconds}s.`}${fg}` : 'Not checked GitHub yet.';
  $('#about-line').textContent = [
    s.auth.state === 'ok' ? `Signed in as ${s.auth.login}.` : '',
    `Marks every new commit on a PR with read-only Claude Code (version ${s.claude?.version ?? '?'}), ${(s.concurrency ?? 1) > 1 ? `up to ${s.concurrency} at a time (each one its own review)` : 'one at a time'}.`,
    typeof s.claude?.reviewers?.line === 'string' ? `Reviewers: ${s.claude.reviewers.line}` : '',
  ].filter(Boolean).join(' ');
}

function verdictRow(recent, r, i, when) {
  const m = markFor(recent, i);
  const name = `${r.repo} #${r.number}`;
  const signed = r.verdict ? `AI ${r.verdict}, CI ${r.ci}${r.cireason && r.cireason !== 'none' ? ` (${r.cireason})` : ''}` : '';
  const words = m.mark === 'cross' ? penned(r.reason) : '';
  const link = r.url ? el('a', { class: 'act', href: r.url, target: '_blank', rel: 'noopener noreferrer', text: 'Review', 'aria-label': `Read the review of ${name}` }) : '';
  // Retry only makes sense after an error: a signed pass or fail is final (the server refuses).
  const retry = r.state === 'error' ? el('button', { type: 'button', class: 'act', text: 'Retry', 'aria-label': `Retry ${name}` }) : '';
  if (retry) retry.addEventListener('click', async () => { retry.disabled = true; await thenRedraw('#recent', () => post('/api/retry', { repo: r.repo, number: r.number, head: r.sha, base: r.base, platform: platformOf(r) })); });
  // Clearing a signed result (so the commit is reviewed again) needs a one-time token from the server.
  const clear = r.verdict && r.base ? el('button', { type: 'button', class: 'act', text: 'Clear', 'aria-label': `Clear the result for ${name}` }) : '';
  if (clear) {
    clear.addEventListener('click', async () => {
      if (!window.confirm(`Forget Strict Dad's signed ${r.state} for ${name} at ${short(r.sha)} and review it again? This is logged.`)) return;
      clear.disabled = true;
      const ids = { repo: r.repo, pr: r.number, head: r.sha, base: r.base, platform: platformOf(r) };
      await thenRedraw('#recent', async () => {
        const t = await fetch('/api/ledger/token', { method: 'POST', headers: { 'X-Strict-Dad': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(ids) });
        if (t.ok) await post('/api/ledger/clear', { ...ids, token: (await t.json()).token });
      });
    });
  }
  const ask = chatReady && r.sha ? el('button', { type: 'button', class: 'act', text: 'Ask', 'aria-label': `Ask Strict Dad about ${name}` }) : '';
  if (ask) ask.addEventListener('click', () => askAbout(r));
  const pr = prLink(r.repo, r.number, platformOf(r));
  pr.classList.add('pr');
  const detail = [short(r.sha), m.mark === 'question' ? '' : signed, words ? '' : r.reason ?? '', m.stamp ? when : ''].filter(Boolean).join(', ');
  return el('li', { class: 'mark' },
    penMark(m.mark, Number(r.number) || 0),
    el('div', {}, pr, el('p', { class: 'detail', text: detail }), words ? el('p', { class: 'pen', text: words }) : '', el('div', { class: 'row-actions' }, ask, link, retry, clear)),
    ...(m.stamp ? [el('p', { class: 'stamp' }, el('small', { text: 'Failed' }), 'SEE ME')] : [el('p', { class: 'word', text: m.word }), el('p', { class: 'when', text: when })]));
}

async function refresh() {
  try {
    const res = await fetch('/api/state');
    if (res.ok) render(await res.json());
  } catch { $('#sub').textContent = 'Strict Dad is not answering. Is the window still open?'; }
}

$('#older').addEventListener('click', () => { showAll = !showAll; if (last) render(last); });
$('#poll').addEventListener('click', async () => { await post('/api/poll'); setTimeout(refresh, 800); });
$('#pause').addEventListener('click', async () => { await post(paused ? '/api/resume' : '/api/pause'); refresh(); });

// ---------- the chat (lib/chat.mjs): it answers questions and changes nothing ----------

let chatReady = false; // can this browser send? (the PC only)
let about = null; // the result the next question is about
let thinking = false;
let shown = '';
let chatTimer = null;

const IDEAS_ABOUT = ['What\'s wrong with it?', 'What do I fix first?', 'How serious is it?'];
const IDEAS = ['What needs my attention?', 'Why is something waiting?'];

function drawIdeas() {
  const box = $('#chat-ideas');
  box.replaceChildren();
  if (!chatReady || thinking) return;
  for (const text of about ? IDEAS_ABOUT : IDEAS) {
    const b = el('button', { type: 'button', class: 'act', text });
    b.addEventListener('click', () => sendChat(text));
    box.append(b);
  }
}

function setAbout(r) {
  about = r ? { repo: r.repo, number: r.number, sha: r.sha, base: r.base, platform: platformOf(r) } : null;
  $('#chat-about').hidden = !about;
  $('#chat-about-text').textContent = about ? `About ${about.repo} #${about.number} at ${short(about.sha)}` : '';
  drawIdeas();
}

function askAbout(r) {
  setAbout(r);
  $('#chat').scrollIntoView({ block: 'nearest' });
  $('#chat-text').focus({ preventScroll: true });
}

function renderChat(c) {
  const ready = c.canSend === true && c.cap > 0;
  const changed = ready !== chatReady || c.thinking !== thinking;
  chatReady = ready;
  thinking = c.thinking;
  $('#chat-text').disabled = !ready;
  $('#chat-send').disabled = !ready || thinking;
  $('#chat-clear').hidden = !ready || !c.messages.length;
  $('#chat-clear').disabled = thinking;
  if (!ready) $('#chat-note').textContent = c.cap > 0 ? 'You can read the chat here. To ask something, open Strict Dad on your PC.' : 'The chat is turned off (chatDailyCap is 0 in config.json).';
  if (changed) drawIdeas();
  const key = JSON.stringify([c.messages.map((m) => m.id), c.thinking]);
  if (key === shown) return;
  shown = key;
  const log = $('#chat-log');
  log.replaceChildren();
  if (!c.messages.length) log.append(el('p', { class: 'soft', text: 'Sit down. Which one are we talking about? Press "Ask" next to a verdict, or just say what\'s on your mind.' }));
  for (const m of c.messages) {
    const who = m.who === 'jess' ? 'You' : 'Strict Dad';
    const box = el('div', { class: `msg ${m.who}` }, el('p', { class: 'msg-who', text: m.about ? `${who}, about ${m.about.repo} #${m.about.number}` : who }), el('p', { class: 'msg-text', text: m.text }));
    log.append(box);
  }
  if (c.thinking) log.append(el('div', { class: 'msg dad' }, el('p', { class: 'msg-who', text: 'Strict Dad' }), el('p', { class: 'msg-text', text: 'Reading it again. Slowly.' })));
  log.scrollTop = log.scrollHeight;
}

async function refreshChat() {
  clearTimeout(chatTimer);
  try {
    const res = await fetch('/api/chat');
    if (res.ok) renderChat(await res.json());
  } catch { /* the line at the top already says he isn't answering */ }
  chatTimer = setTimeout(refreshChat, thinking ? 1000 : 5000);
}

async function chatPost(path, body) {
  const res = await fetch(path, { method: 'POST', headers: { 'X-Strict-Dad': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error ?? 'That didn\'t send.');
}

function fitBox() {
  const t = $('#chat-text');
  t.style.height = 'auto';
  t.style.height = `${Math.min(t.scrollHeight + 2, 160)}px`;
}

async function sendChat(text) {
  if (!chatReady || thinking || !text.trim()) return;
  $('#chat-send').disabled = true;
  $('#chat-note').textContent = '';
  try {
    await chatPost('/api/chat/send', { text, ...(about ? { about } : {}) });
    if ($('#chat-text').value === text) { $('#chat-text').value = ''; fitBox(); }
  } catch (err) { $('#chat-note').textContent = err.message; }
  await refreshChat();
}

$('#chat-form').addEventListener('submit', (e) => { e.preventDefault(); sendChat($('#chat-text').value); });
$('#chat-text').addEventListener('input', fitBox);
$('#chat-text').addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); sendChat($('#chat-text').value); } });
$('#chat-about-off').addEventListener('click', () => { setAbout(null); $('#chat-text').focus(); });
$('#chat-clear').addEventListener('click', async () => {
  if (!window.confirm('Clear this chat? It only removes the messages, no verdicts.')) return;
  try { await chatPost('/api/chat/clear', {}); $('#chat-note').textContent = ''; } catch (err) { $('#chat-note').textContent = err.message; }
  refreshChat();
});

refreshChat().then(refresh);
setInterval(refresh, 3000);
