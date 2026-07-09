"""A minimal self-contained web viewport for Airlock.

Not the Step-8 dashboard -- just a single page served by FastAPI so a human can
type a package and watch a real verdict render, instead of reading JSON. It calls
the existing /investigate endpoint. The polished dashboard and the "Sargeant Air"
narration come later.
"""

INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Airlock</title>
<style>
  :root {
    --bg: #0d1117; --panel: #161b22; --border: #30363d; --text: #e6edf3;
    --muted: #8b949e; --accent: #58a6ff;
    --allow: #3fb950; --flag: #d29922; --block: #f85149;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--text);
    font: 15px/1.5 ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    display: flex; justify-content: center; padding: 40px 16px;
  }
  .wrap { width: 100%; max-width: 720px; }
  header { text-align: center; margin-bottom: 28px; }
  h1 { margin: 0; font-size: 30px; letter-spacing: -0.5px; }
  .tag { color: var(--muted); margin-top: 6px; }
  form {
    display: flex; gap: 8px; flex-wrap: wrap; background: var(--panel);
    border: 1px solid var(--border); border-radius: 12px; padding: 12px;
  }
  input {
    flex: 1 1 220px; min-width: 0; background: #0d1117; color: var(--text);
    border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; font-size: 15px;
  }
  input.ver { flex: 0 1 120px; }
  button {
    background: var(--accent); color: #04101f; border: 0; border-radius: 8px;
    padding: 10px 18px; font-weight: 600; font-size: 15px; cursor: pointer;
  }
  button:disabled { opacity: .6; cursor: default; }
  .result { margin-top: 24px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; }
  .verdict { padding: 22px; display: flex; align-items: center; gap: 16px; }
  .badge {
    font-size: 20px; font-weight: 800; letter-spacing: .5px; padding: 8px 16px;
    border-radius: 8px; color: #04101f;
  }
  .ALLOW .badge { background: var(--allow); }
  .FLAG  .badge { background: var(--flag); }
  .BLOCK .badge { background: var(--block); }
  .ALLOW { border-left: 4px solid var(--allow); }
  .FLAG  { border-left: 4px solid var(--flag); }
  .BLOCK { border-left: 4px solid var(--block); }
  .head-meta { color: var(--muted); font-size: 13px; }
  .head-meta b { color: var(--text); }
  .reason { padding: 0 22px 18px; color: var(--text); }
  .rec { padding: 0 22px 18px; color: var(--muted); font-size: 14px; }
  .evidence { border-top: 1px solid var(--border); }
  .evidence h3 { margin: 0; padding: 14px 22px 6px; font-size: 12px; text-transform: uppercase; letter-spacing: 1px; color: var(--muted); }
  .row { padding: 8px 22px; border-top: 1px solid #21262d; display: flex; gap: 12px; font-size: 13px; }
  .row .sig { color: var(--accent); flex: 0 0 150px; font-family: ui-monospace, SFMono-Regular, monospace; }
  .row .detail { color: var(--muted); word-break: break-word; }
  .msg { text-align: center; color: var(--muted); padding: 30px; }
  .err { color: var(--block); }
  footer { text-align: center; color: var(--muted); font-size: 12px; margin-top: 30px; }
</style>
</head>
<body>
  <div class="wrap">
    <header>
      <h1>&#128274; Airlock</h1>
      <div class="tag">The guardian at your dependency's door &mdash; it inspects an npm package before you install it.</div>
    </header>

    <form id="f">
      <input id="pkg" placeholder="package name (e.g. left-pad)" autocomplete="off" autofocus />
      <input id="ver" class="ver" placeholder="version" value="" autocomplete="off" />
      <button id="go" type="submit">Investigate</button>
    </form>

    <div class="result" id="result"></div>
    <footer>Static inspection only &mdash; Airlock never runs package code. Verdict by rules, no model in the decision.</footer>
  </div>

<script>
const result = document.getElementById('result');
const form = document.getElementById('f');
const go = document.getElementById('go');

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const pkg = document.getElementById('pkg').value.trim();
  const ver = document.getElementById('ver').value.trim();
  if (!pkg || !ver) { result.innerHTML = '<div class="msg err">Enter a package name and a version.</div>'; return; }
  go.disabled = true;
  result.innerHTML = '<div class="msg">Investigating ' + esc(pkg) + '@' + esc(ver) + ' &hellip;</div>';
  try {
    const r = await fetch('/investigate?package=' + encodeURIComponent(pkg) + '&version=' + encodeURIComponent(ver));
    if (!r.ok) throw new Error('HTTP ' + r.status);
    render(await r.json());
  } catch (err) {
    result.innerHTML = '<div class="msg err">Could not investigate: ' + esc(err.message) + '</div>';
  } finally {
    go.disabled = false;
  }
});

function esc(s){ return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

function render(v) {
  const rows = (v.evidence || []).map(e =>
    '<div class="row"><div class="sig">' + esc(e.signal) + '</div><div class="detail">' + esc(e.detail) + '</div></div>'
  ).join('');
  result.innerHTML =
    '<div class="card ' + esc(v.decision) + '">' +
      '<div class="verdict">' +
        '<div class="badge">' + esc(v.decision) + '</div>' +
        '<div class="head-meta"><b>' + esc(v.package) + '@' + esc(v.version) + '</b>' +
          ' &middot; confidence: <b>' + esc(v.confidence) + '</b>' +
          ' &middot; decided by: <b>' + esc(v.decided_by) + '</b></div>' +
      '</div>' +
      '<div class="reason">' + esc(v.reasoning) + '</div>' +
      '<div class="rec">' + esc(v.recommended_action) + '</div>' +
      '<div class="evidence"><h3>Evidence</h3>' + rows + '</div>' +
    '</div>';
}
</script>
</body>
</html>"""
