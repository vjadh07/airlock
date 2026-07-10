"""Sargeant Air: the live investigation UI.

A single self-contained page (no build step, no external assets) that opens the
`GET /investigate/stream` Server-Sent Events feed and narrates the investigation
in real time through a 2D officer character. Sargeant Air reacts as each tool
runs, tenses up on a suspicious finding, and lands on the verdict. The exact same
page is what a desktop always-on-top overlay would host later, so the character
can float anywhere on screen, not just in a browser tab.

The decision still comes from the rules, never the character. Sargeant Air only
narrates what the backend already decided.
"""

AIR_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Airlock &middot; Sargeant Air</title>
<style>
  :root {
    --bg:#0a0e14; --panel:#111823; --panel2:#0d141d; --border:#1e2a3a;
    --text:#e6edf3; --muted:#8b9bb0; --accent:#58a6ff;
    --allow:#3fb950; --flag:#d8a12a; --block:#f85149;
    --mood:#3a4a5f;
  }
  * { box-sizing:border-box; }
  html,body { margin:0; height:100%; }
  body {
    background:radial-gradient(1200px 600px at 50% -10%, #14203040, transparent), var(--bg);
    color:var(--text);
    font:15px/1.55 ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    display:flex; justify-content:center; padding:28px 16px 60px;
  }
  .wrap { width:100%; max-width:960px; }
  header { text-align:center; margin-bottom:18px; }
  h1 { margin:0; font-size:24px; letter-spacing:-.3px; }
  h1 .lock { opacity:.9; }
  .tag { color:var(--muted); margin-top:4px; font-size:13.5px; }

  form {
    display:flex; gap:8px; flex-wrap:wrap; background:var(--panel);
    border:1px solid var(--border); border-radius:14px; padding:10px; margin-bottom:10px;
  }
  input {
    flex:1 1 240px; min-width:0; background:var(--panel2); color:var(--text);
    border:1px solid var(--border); border-radius:9px; padding:11px 13px; font-size:15px;
  }
  input.ver { flex:0 1 130px; }
  input:focus { outline:none; border-color:var(--accent); }
  button.go {
    background:var(--accent); color:#04101f; border:0; border-radius:9px;
    padding:11px 20px; font-weight:700; font-size:15px; cursor:pointer;
  }
  button.go:disabled { opacity:.55; cursor:default; }
  .chips { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:18px; align-items:center; }
  .chips span { color:var(--muted); font-size:12.5px; margin-right:2px; }
  .chip {
    background:var(--panel); color:var(--text); border:1px solid var(--border);
    border-radius:20px; padding:6px 13px; font-size:12.5px; cursor:pointer;
  }
  .chip:hover { border-color:var(--accent); }

  .stage { display:grid; grid-template-columns:300px 1fr; gap:16px; }
  @media (max-width:760px){ .stage { grid-template-columns:1fr; } }

  /* character */
  .officer {
    background:linear-gradient(180deg, var(--panel), var(--panel2));
    border:1px solid var(--border); border-radius:16px; padding:20px 16px 18px;
    display:flex; flex-direction:column; align-items:center; text-align:center;
    position:relative; overflow:hidden;
  }
  .aura {
    position:absolute; top:-40px; left:50%; transform:translateX(-50%);
    width:260px; height:260px; border-radius:50%; filter:blur(48px); opacity:.35;
    background:var(--mood); transition:background .5s ease, opacity .5s ease;
  }
  .char { position:relative; width:180px; height:190px; z-index:1; }
  .char > svg, .char > .art { position:absolute; inset:0; width:100%; height:100%; }
  .char svg { display:block; }
  /* Character art from /assets/air. Hidden until it loads; the SVG is the
     fallback. Same idle/work/shake motion applies whichever is showing. */
  .art { display:none; object-fit:contain; transform-origin:50% 92%; animation:idle 3.4s ease-in-out infinite; }
  .stage.working .art { animation:work 1.1s ease-in-out infinite; }
  .stage.alert .art { animation:shake .5s ease-in-out infinite; }
  .bob { transform-origin:50% 90%; animation:idle 3.4s ease-in-out infinite; }
  .stage.working .bob { animation:work 1.1s ease-in-out infinite; }
  .stage.alert  .bob { animation:shake .5s ease-in-out infinite; }
  @keyframes idle { 0%,100%{transform:translateY(0)} 50%{transform:translateY(-5px)} }
  @keyframes work { 0%,100%{transform:translateY(0) rotate(-1deg)} 50%{transform:translateY(-3px) rotate(1deg)} }
  @keyframes shake { 0%,100%{transform:translateX(0)} 25%{transform:translateX(-4px)} 75%{transform:translateX(4px)} }

  .glass { opacity:0; transition:opacity .25s ease; transform-origin:60px 70px; }
  .stage.working .glass { opacity:1; animation:sweep 1.6s ease-in-out infinite; }
  @keyframes sweep { 0%,100%{transform:translate(0,0) rotate(0)} 50%{transform:translate(10px,6px) rotate(8deg)} }
  .sweat { opacity:0; }
  .stage.alert .sweat { opacity:1; animation:drip 1.2s ease-in infinite; }
  @keyframes drip { 0%{transform:translateY(0);opacity:0} 30%{opacity:1} 100%{transform:translateY(14px);opacity:0} }

  .rank { margin-top:12px; z-index:1; }
  .rank .name { font-weight:800; letter-spacing:.4px; }
  .rank .role { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:1.5px; }

  .bubble {
    position:relative; z-index:1; margin-top:14px; background:var(--panel2);
    border:1px solid var(--border); border-radius:12px; padding:11px 13px; min-height:64px;
    font-size:13.5px; color:var(--text); width:100%;
  }
  .bubble:before {
    content:""; position:absolute; top:-8px; left:50%; transform:translateX(-50%) rotate(45deg);
    width:14px; height:14px; background:var(--panel2); border-left:1px solid var(--border);
    border-top:1px solid var(--border);
  }

  /* feed */
  .feed {
    background:var(--panel); border:1px solid var(--border); border-radius:16px;
    padding:8px; min-height:340px; display:flex; flex-direction:column;
  }
  .feed h3 {
    margin:6px 8px 8px; font-size:11px; text-transform:uppercase; letter-spacing:1.4px; color:var(--muted);
  }
  .steps { list-style:none; margin:0; padding:0; overflow:auto; }
  .step {
    display:flex; gap:10px; align-items:flex-start; padding:9px 10px; border-radius:10px;
    animation:pop .25s ease; border:1px solid transparent;
  }
  .step + .step { margin-top:4px; }
  @keyframes pop { from{opacity:0; transform:translateY(6px)} to{opacity:1; transform:none} }
  .dot { flex:0 0 auto; width:9px; height:9px; border-radius:50%; margin-top:6px; background:var(--accent); }
  .step.done .dot { background:var(--allow); }
  .step.bad { background:#2a151599; border-color:#5c2626; }
  .step.bad .dot { background:var(--block); }
  .step .k { font-family:ui-monospace, SFMono-Regular, monospace; font-size:12.5px; color:var(--accent); }
  .step.bad .k { color:var(--block); }
  .step .d { color:var(--muted); font-size:12.5px; word-break:break-word; }
  .empty { color:var(--muted); text-align:center; padding:60px 10px; font-size:13.5px; }

  /* verdict */
  .verdict { margin-top:16px; border-radius:16px; overflow:hidden; border:1px solid var(--border); display:none; }
  .verdict.show { display:block; animation:pop .3s ease; }
  .vhead { display:flex; align-items:center; gap:14px; padding:18px 20px; }
  .vbadge { font-size:19px; font-weight:800; letter-spacing:.5px; padding:8px 16px; border-radius:9px; color:#04101f; }
  .v-ALLOW { border-left:5px solid var(--allow); } .v-ALLOW .vbadge{ background:var(--allow); }
  .v-FLAG  { border-left:5px solid var(--flag); }  .v-FLAG  .vbadge{ background:var(--flag); }
  .v-BLOCK { border-left:5px solid var(--block); } .v-BLOCK .vbadge{ background:var(--block); }
  .vmeta { color:var(--muted); font-size:13px; } .vmeta b{ color:var(--text); }
  .vreason { padding:0 20px 14px; }
  .vrec { padding:0 20px 18px; color:var(--muted); font-size:13.5px; }
  footer { text-align:center; color:var(--muted); font-size:12px; margin-top:26px; }
</style>
</head>
<body>
  <div class="wrap">
    <header>
      <h1><span class="lock">&#128274;</span> Airlock</h1>
      <div class="tag">Sargeant Air inspects an npm package before you install it, live. He watches what it does, not just what it claims.</div>
    </header>

    <form id="f">
      <input id="pkg" placeholder="package name (e.g. left-pad)" autocomplete="off" autofocus />
      <input id="ver" class="ver" placeholder="version (e.g. 1.3.0)" autocomplete="off" />
      <button id="go" class="go" type="submit">Investigate</button>
    </form>
    <div class="chips">
      <span>try:</span>
      <button class="chip" data-p="left-pad" data-v="1.3.0">left-pad@1.3.0 (safe)</button>
      <button class="chip" data-p="fast-json-parse" data-v="2.0.1">fast-json-parse@2.0.1 (suspicious)</button>
      <button class="chip" data-p="chalk-themes" data-v="1.0.0">chalk-themes@1.0.0 (malware)</button>
    </div>

    <div class="stage" id="stage">
      <div class="officer">
        <div class="aura" id="aura"></div>
        <div class="char">
          <img class="art" id="art" alt="Sargeant Air" />
          <svg id="svgchar" viewBox="0 0 180 190" aria-label="Sargeant Air">
            <g class="bob">
              <!-- body -->
              <path d="M40 190 q50 -46 100 0 Z" fill="#20364e"/>
              <rect x="60" y="150" width="60" height="30" rx="8" fill="#274363"/>
              <!-- badge star -->
              <path id="badge" d="M90 158 l3 6 7 1 -5 5 1 7 -6 -3 -6 3 1 -7 -5 -5 7 -1 Z" fill="#f2c94c"/>
              <!-- neck -->
              <rect x="80" y="118" width="20" height="20" rx="6" fill="#e8b58c"/>
              <!-- head -->
              <circle cx="90" cy="96" r="34" fill="#f0c19b"/>
              <!-- ears -->
              <circle cx="56" cy="96" r="6" fill="#e8b58c"/><circle cx="124" cy="96" r="6" fill="#e8b58c"/>
              <!-- cap -->
              <path d="M56 78 q34 -30 68 0 Z" fill="#16273a"/>
              <rect x="52" y="76" width="76" height="10" rx="5" fill="#1d314a"/>
              <rect x="78" y="60" width="24" height="14" rx="4" fill="#22364f"/>
              <path id="capbadge" d="M90 63 l2 4 5 1 -3.5 3.5 1 5 -4.5 -2.5 -4.5 2.5 1 -5 -3.5 -3.5 5 -1 Z" fill="#f2c94c"/>
              <!-- brows -->
              <rect id="browL" x="70" y="86" width="14" height="4" rx="2" fill="#7a5334"/>
              <rect id="browR" x="96" y="86" width="14" height="4" rx="2" fill="#7a5334"/>
              <!-- eyes -->
              <circle cx="77" cy="95" r="4.4" fill="#20303f"/>
              <circle cx="103" cy="95" r="4.4" fill="#20303f"/>
              <!-- mustache -->
              <path id="stache" d="M74 110 q16 8 32 0 q-16 4 -32 0 Z" fill="#7a5334"/>
              <!-- mouth -->
              <path id="mouth" d="M80 114 q10 6 20 0" stroke="#7a3b32" stroke-width="3" fill="none" stroke-linecap="round"/>
              <!-- sweat -->
              <circle class="sweat" cx="120" cy="92" r="4" fill="#7fd3ff"/>
            </g>
            <!-- magnifying glass -->
            <g class="glass">
              <circle cx="132" cy="120" r="15" fill="#9fd0ff33" stroke="#8fc6ff" stroke-width="3"/>
              <rect x="143" y="131" width="18" height="5" rx="2.5" transform="rotate(40 143 131)" fill="#8fc6ff"/>
            </g>
          </svg>
        </div>
        <div class="rank">
          <div class="name">Sargeant Air</div>
          <div class="role">Dependency Patrol</div>
        </div>
        <div class="bubble" id="bubble">Give me a package and a version, and I'll go take a look. I never run its code, I just inspect it.</div>
      </div>

      <div class="feed">
        <h3>Live investigation</h3>
        <ul class="steps" id="steps"><li class="empty" id="empty">The trace will show up here, one step at a time.</li></ul>
      </div>
    </div>

    <div class="verdict" id="verdict">
      <div class="vhead">
        <div class="vbadge" id="vbadge"></div>
        <div class="vmeta" id="vmeta"></div>
      </div>
      <div class="vreason" id="vreason"></div>
      <div class="vrec" id="vrec"></div>
    </div>

    <footer>Static inspection only. Airlock never runs package code. The BLOCK / FLAG / ALLOW decision is made by rules, not by a model.</footer>
  </div>

<script>
const $ = id => document.getElementById(id);
const stage = $('stage'), steps = $('steps'), bubble = $('bubble'), aura = $('aura');
const go = $('go');
let es = null;

const MOOD = { idle:'#3a4a5f', work:'#2f6fb0', alert:'#b0492f', ALLOW:'#2f8a44', FLAG:'#b0862a', BLOCK:'#b03a34' };

const LINES = {
  registry_metadata: "Let's see who published this and how old it is.",
  downloads:         "Checking how many people actually use it.",
  osv_advisories:    "Cross-checking the known-malware database.",
  typosquat:         "Is this name pretending to be a popular package?",
  fetch_tarball:     "Opening up the package to look inside. I don't run it.",
  install_scripts:   "Reading the install scripts. This is where malware usually hides.",
  scan_contents:     "Scanning the files for network calls, obfuscation, secrets.",
  deobfuscate:       "Decoding any hidden payloads to see what they really do."
};
const NICE = {
  registry_metadata:"registry", downloads:"downloads", osv_advisories:"OSV advisories",
  typosquat:"typosquat", fetch_tarball:"open package", install_scripts:"install scripts",
  scan_contents:"scan contents", deobfuscate:"deobfuscate"
};
const BAD_HINTS = ["reveals_remote_code=True","runs_remote_code=True","malicious=True","suspicious=True"];

function setMood(m){ aura.style.background = MOOD[m] || MOOD.idle; }
function setStage(cls){ stage.className = 'stage' + (cls ? ' '+cls : ''); }
function say(t){ bubble.textContent = t; }
function esc(s){ return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

// Character art from /assets/air, SVG fallback. Poses: idle/working/alert and
// the verdicts. FLAG reuses the alert art until a dedicated flag pose exists.
const art=$('art'), svgchar=$('svgchar');
const POSES={ idle:'air-idle', working:'air-working', alert:'air-alert', ALLOW:'air-allow', FLAG:'air-alert', BLOCK:'air-block' };
let artOk=false;
art.addEventListener('load',()=>{ artOk=true; art.style.display='block'; svgchar.style.display='none'; });
art.addEventListener('error',()=>{
  if(!artOk){ art.style.display='none'; svgchar.style.display='block'; }
  else { const idle='/assets/air/air-idle.png'; if(art.dataset.cur!==idle){ art.dataset.cur=idle; art.src=idle; } }
});
function setPose(key){ const p=POSES[key]; if(!p) return; const src='/assets/air/'+p+'.png';
  if(art.dataset.cur===src) return; art.dataset.cur=src; art.src=src; }
setPose('idle');

function reset(){
  steps.innerHTML=''; $('verdict').className='verdict';
  setStage('working'); setMood('work'); setPose('working');
}

function addStep(name){
  const li=document.createElement('li'); li.className='step'; li.id='step-'+name;
  li.innerHTML='<span class="dot"></span><div><div class="k">'+esc(NICE[name]||name)+'</div><div class="d">working...</div></div>';
  steps.appendChild(li); steps.scrollTop=steps.scrollHeight; return li;
}
function finishStep(name, summary){
  const li=$('step-'+name)||addStep(name);
  const bad=BAD_HINTS.some(h=>String(summary).includes(h));
  li.classList.add('done'); if(bad) li.classList.add('bad');
  li.querySelector('.d').textContent = humanize(name, summary, bad);
  if(bad){ setStage('alert'); setMood('alert'); setPose('alert'); say("Wait a second. "+dangerLine(name)); }
}
function humanize(name, summary, bad){
  if(bad) return dangerLine(name);
  const s=String(summary||'');
  return s.includes(': ') ? s.split(': ').slice(1).join(': ') : s;
}
function dangerLine(name){
  if(name==='deobfuscate') return "a hidden payload decodes to code that fetches and runs a remote script.";
  if(name==='install_scripts') return "an install script fetches a remote resource and executes it.";
  if(name==='osv_advisories') return "it is listed as known malware.";
  if(name==='typosquat') return "the name looks like a typosquat of a popular package.";
  return "this looks off.";
}

function showVerdict(v){
  setStage(''); setMood(v.decision); setPose(v.decision);
  const box=$('verdict'); box.className='verdict show v-'+v.decision;
  $('vbadge').textContent=v.decision;
  $('vmeta').innerHTML='<b>'+esc(v.package||'')+'</b> &middot; confidence <b>'+esc(v.confidence||'')+'</b> &middot; decided by <b>'+esc(v.decided_by||'rule')+'</b>';
  $('vreason').textContent=v.reasoning||'';
  $('vrec').textContent=v.recommended_action||'';
  const verdictLine={ALLOW:"All clear. Nothing dangerous in this one, you're good to install.",
    FLAG:"Hold on. A few things here are worth a human look before you install.",
    BLOCK:"Stop. This behaves like malware. Do not install it."};
  say(verdictLine[v.decision]||v.reasoning||'Done.');
}

function investigate(pkg, ver){
  if(es){ es.close(); es=null; }
  if(!pkg || !ver){ say("I need a package name and a version to go on."); return; }
  go.disabled=true; reset(); say(LINES.registry_metadata);
  const url='/investigate/stream?package='+encodeURIComponent(pkg)+'&version='+encodeURIComponent(ver);
  es=new EventSource(url);
  es.addEventListener('tool_started', e=>{ const d=JSON.parse(e.data);
    if(stage.className.indexOf('alert')<0){ setStage('working'); setMood('work'); setPose('working'); }
    if(LINES[d.name]) say(LINES[d.name]); addStep(d.name); });
  es.addEventListener('tool_result', e=>{ const d=JSON.parse(e.data); finishStep(d.name, d.summary); });
  es.addEventListener('agent_thought', e=>{ const d=JSON.parse(e.data); if(d.text) say(d.text); });
  es.addEventListener('verdict', e=>{ showVerdict(JSON.parse(e.data)); });
  es.addEventListener('agent_error', e=>{ const d=JSON.parse(e.data); say("Something went wrong: "+(d.message||'')); });
  es.addEventListener('done', ()=>{ if(es){es.close(); es=null;} go.disabled=false; });
  es.onerror=()=>{ go.disabled=false; if(es){es.close(); es=null;} };
}

$('f').addEventListener('submit', e=>{ e.preventDefault();
  investigate($('pkg').value.trim(), $('ver').value.trim()); });
document.querySelectorAll('.chip').forEach(c=>c.addEventListener('click', ()=>{
  $('pkg').value=c.dataset.p; $('ver').value=c.dataset.v; investigate(c.dataset.p, c.dataset.v); }));
</script>
</body>
</html>"""
