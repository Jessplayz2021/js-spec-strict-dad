// JS SPEC // STRICT DAD - status page. No framework, no innerHTML: every bit of text from the
// server goes in with textContent.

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
  if (s < 60) return `${s}s ago`;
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

let paused = false;

function render(s) {
  paused = s.paused;
  forgeUrl = typeof s.forge?.url === 'string' && /^http:\/\/127\.0\.0\.1:\d{1,5}$/.test(s.forge.url) ? s.forge.url : null;
  $('#sub').textContent = `${s.demo ? 'Demo mode: made-up PRs, nothing is sent to GitHub. ' : ''}Reviews every new PR commit in your js-spec-* repos with read-only Claude Code, ${(s.concurrency ?? 1) > 1 ? `up to ${s.concurrency} at a time (each one its own review)` : 'one at a time'}.`;
  $('#today').textContent = `${s.reviewsToday} / ${s.dailyCap}`;
  const active = s.runningAll ?? (s.running ? [s.running] : []);
  $('#queued').textContent = String(s.queue.length + active.length);
  $('#github').textContent = s.auth.state === 'ok' ? `Signed in as ${s.auth.login}` : s.auth.message || s.auth.state;
  $('#claude').textContent = `${s.claude?.error ? s.claude.error : `Version ${s.claude?.version ?? '?'}`}${s.claude?.signingKey === false ? ' - NO SIGNING KEY, reviews are paused (see the terminal)' : ''}`;
  $('#reviewers').textContent = typeof s.claude?.reviewers?.line === 'string' ? `Reviewers: ${s.claude.reviewers.line}` : '';
  $('#pause').textContent = s.paused ? 'Resume' : 'Pause';
  // GitHub's own status (from the hub): a line while it's degraded or down, else empty and hidden.
  const banner = typeof s.github?.banner === 'string' ? s.github.banner : '';
  if ($('#gh-banner').textContent !== banner) $('#gh-banner').textContent = banner;

  const run = $('#running');
  run.replaceChildren();
  active.forEach((r, i) => run.append(...(i ? [el('br')] : []), prLink(r.repo, r.number, platformOf(r)), ` at ${short(r.sha)}: ${r.step} (started ${ago(r.startedAt)})${r.agent ? ' - agent PR' : ''}`));
  if (!active.length) run.textContent = s.paused ? 'Paused.' : s.capped ? `Daily cap reached (${s.dailyCap}). The queue waits until tomorrow.` : 'Nothing.';

  const q = $('#queue');
  q.replaceChildren();
  if (!s.queue.length) q.append(el('li', { class: 'muted', text: 'Empty.' }));
  s.queue.forEach((j, i) => {
    // "Review next": order only (the server keeps the concurrency limit and the caps). PC only.
    const next = i > 0 ? el('button', { type: 'button', class: 'small-btn', text: 'Review next' }) : '';
    if (next) next.addEventListener('click', async () => { next.disabled = true; await post('/api/queue/next', { repo: j.repo, number: j.number, head: j.sha, base: j.base, platform: platformOf(j) }); refresh(); });
    q.append(el('li', {}, prLink(j.repo, j.number, platformOf(j)), ` ${short(j.sha)} ${j.title ? `- ${j.title}` : ''}${j.agent ? ' (agent)' : ''} `, next));
  });
  for (const w of s.waiting ?? []) {
    const [repo, num, head] = String(w.key).split('|');
    q.append(el('li', { class: 'muted', text: `waiting: ${repo} #${num} ${short(head)} - ${w.reason}` }));
  }

  const body = $('#recent');
  body.replaceChildren();
  if (!s.recent.length) body.append(el('tr', {}, el('td', { colspan: '6', class: 'muted', text: 'No reviews yet.' })));
  for (const r of s.recent) {
    const signed = r.verdict ? `AI ${r.verdict}, CI ${r.ci}${r.cireason && r.cireason !== 'none' ? ` (${r.cireason})` : ''}` : '';
    const counts = [signed, r.reason ?? ''].filter(Boolean).join(' - ');
    const result = el('span', { class: `tag ${r.state}`, text: r.state });
    const link = r.url ? el('a', { href: r.url, target: '_blank', rel: 'noopener noreferrer', text: 'Review' }) : '';
    // Retry only makes sense after an error: a signed pass or fail is final (the server refuses).
    const retry = r.state === 'error' ? el('button', { type: 'button', class: 'small-btn', text: 'Retry' }) : '';
    if (retry) retry.addEventListener('click', async () => { retry.disabled = true; await post('/api/retry', { repo: r.repo, number: r.number, head: r.sha, base: r.base, platform: platformOf(r) }); refresh(); });
    // Clearing a signed result (so the commit is reviewed again) needs a one-time token from the server.
    const clear = r.verdict && r.base ? el('button', { type: 'button', class: 'small-btn', text: 'Clear' }) : '';
    if (clear) {
      clear.addEventListener('click', async () => {
        if (!window.confirm(`Forget Strict Dad's signed ${r.state} for ${r.repo} #${r.number} at ${short(r.sha)} and review it again? This is logged.`)) return;
        clear.disabled = true;
        const ids = { repo: r.repo, pr: r.number, head: r.sha, base: r.base, platform: platformOf(r) };
        const t = await fetch('/api/ledger/token', { method: 'POST', headers: { 'X-Strict-Dad': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(ids) });
        if (t.ok) await post('/api/ledger/clear', { ...ids, token: (await t.json()).token });
        refresh();
      });
    }
    const ask = chatReady && r.sha ? el('button', { type: 'button', class: 'small-btn', text: 'Ask' }) : '';
    if (ask) { ask.setAttribute('aria-label', `Ask Strict Dad about ${r.repo} #${r.number}`); ask.addEventListener('click', () => askAbout(r)); }
    body.append(el('tr', {},
      el('td', {}, prLink(r.repo, r.number, platformOf(r))),
      el('td', { class: 'mono', text: short(r.sha) }),
      el('td', {}, result),
      el('td', { text: counts }),
      el('td', { text: ago(r.at) }),
      el('td', { class: 'row-actions' }, ask, ' ', link, ' ', retry, ' ', clear)));
  }
  const p = s.lastPoll;
  const fg = p?.forge ? (p.forge.error ? ` Forge: ${p.forge.error}` : ` Forge: ${p.forge.repos} repos, ${p.forge.prs} open PRs.`) : '';
  $('#poll-line').textContent = p ? `${p.error ? `Last check ${ago(p.at)}: ${p.error}` : `Last check ${ago(p.at)}: ${p.repos} repos, ${p.prs} open PRs. Checks every ${s.pollSeconds}s.`}${fg}` : 'Not checked GitHub yet.';
}

async function refresh() {
  try {
    const res = await fetch('/api/state');
    if (res.ok) render(await res.json());
  } catch { $('#sub').textContent = 'Strict Dad is not answering. Is the window still open?'; }
}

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
    const b = el('button', { type: 'button', class: 'idea', text });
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
  if (!c.messages.length) log.append(el('p', { class: 'chat-empty muted', text: 'Sit down. Which one are we talking about? Press "Ask" next to a verdict, or just say what\'s on your mind.' }));
  for (const m of c.messages) {
    const who = m.who === 'jess' ? 'You' : 'Strict Dad';
    const box = el('div', { class: `msg ${m.who}` }, el('p', { class: 'msg-who', text: m.about ? `${who}, about ${m.about.repo} #${m.about.number}` : who }), el('p', { class: 'msg-text', text: m.text }));
    log.append(box);
  }
  if (c.thinking) log.append(el('div', { class: 'msg dad' }, el('p', { class: 'msg-who', text: 'Strict Dad' }), el('p', { class: 'msg-text muted', text: 'Reading it again. Slowly.' })));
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
