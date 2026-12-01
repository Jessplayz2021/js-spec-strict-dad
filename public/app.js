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
const prLink = (repo, number) => {
  const a = el('a', { href: `https://github.com/Jessplayz2021/${encodeURIComponent(repo)}/pull/${Number(number)}`, target: '_blank', rel: 'noopener noreferrer', text: `${repo} #${number}` });
  return a;
};

async function post(path, body) {
  const res = await fetch(path, { method: 'POST', headers: { 'X-Strict-Dad': '1', 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  return res.ok;
}

let paused = false;

function render(s) {
  paused = s.paused;
  $('#sub').textContent = `${s.demo ? 'Demo mode: made-up PRs, nothing is sent to GitHub. ' : ''}Reviews every new PR commit in your js-spec-* repos with read-only Claude Code, one at a time.`;
  $('#today').textContent = `${s.reviewsToday} / ${s.dailyCap}`;
  $('#queued').textContent = String(s.queue.length + (s.running ? 1 : 0));
  $('#github').textContent = s.auth.state === 'ok' ? `Signed in as ${s.auth.login}` : s.auth.message || s.auth.state;
  $('#claude').textContent = `${s.claude?.error ? s.claude.error : `Version ${s.claude?.version ?? '?'}`}${s.claude?.signingKey === false ? ' - NO SIGNING KEY, reviews are paused (see the terminal)' : ''}`;
  $('#pause').textContent = s.paused ? 'Resume' : 'Pause';

  const run = $('#running');
  run.replaceChildren();
  if (s.running) run.append(prLink(s.running.repo, s.running.number), ` at ${short(s.running.sha)}: ${s.running.step} (started ${ago(s.running.startedAt)})${s.running.agent ? ' - agent PR' : ''}`);
  else run.textContent = s.paused ? 'Paused.' : s.capped ? `Daily cap reached (${s.dailyCap}). The queue waits until tomorrow.` : 'Nothing.';

  const q = $('#queue');
  q.replaceChildren();
  if (!s.queue.length) q.append(el('li', { class: 'muted', text: 'Empty.' }));
  for (const j of s.queue) q.append(el('li', {}, prLink(j.repo, j.number), ` ${short(j.sha)} ${j.title ? `- ${j.title}` : ''}${j.agent ? ' (agent)' : ''}`));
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
    if (retry) retry.addEventListener('click', async () => { retry.disabled = true; await post('/api/retry', { repo: r.repo, number: r.number, head: r.sha, base: r.base }); refresh(); });
    // Clearing a signed result (so the commit is reviewed again) needs a one-time token from the server.
    const clear = r.verdict && r.base ? el('button', { type: 'button', class: 'small-btn', text: 'Clear' }) : '';
    if (clear) {
      clear.addEventListener('click', async () => {
        if (!window.confirm(`Forget Strict Dad's signed ${r.state} for ${r.repo} #${r.number} at ${short(r.sha)} and review it again? This is logged.`)) return;
        clear.disabled = true;
        const ids = { repo: r.repo, pr: r.number, head: r.sha, base: r.base };
        const t = await fetch('/api/ledger/token', { method: 'POST', headers: { 'X-Strict-Dad': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(ids) });
        if (t.ok) await post('/api/ledger/clear', { ...ids, token: (await t.json()).token });
        refresh();
      });
    }
    body.append(el('tr', {},
      el('td', {}, prLink(r.repo, r.number)),
      el('td', { class: 'mono', text: short(r.sha) }),
      el('td', {}, result),
      el('td', { text: counts }),
      el('td', { text: ago(r.at) }),
      el('td', {}, link, ' ', retry, ' ', clear)));
  }
  const p = s.lastPoll;
  $('#poll-line').textContent = p ? (p.error ? `Last check ${ago(p.at)}: ${p.error}` : `Last check ${ago(p.at)}: ${p.repos} repos, ${p.prs} open PRs. Checks every ${s.pollSeconds}s.`) : 'Not checked GitHub yet.';
}

async function refresh() {
  try {
    const res = await fetch('/api/state');
    if (res.ok) render(await res.json());
  } catch { $('#sub').textContent = 'Strict Dad is not answering. Is the window still open?'; }
}

$('#poll').addEventListener('click', async () => { await post('/api/poll'); setTimeout(refresh, 800); });
$('#pause').addEventListener('click', async () => { await post(paused ? '/api/resume' : '/api/pause'); refresh(); });
refresh();
setInterval(refresh, 3000);
