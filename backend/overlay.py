"""The Sargeant Air desktop overlay page.

This is the UI the Electron companion floats on top of your screen. It is tuned
for a frameless, transparent, always-on-top window: the page background is
transparent so only the glass card shows, the header is a drag region so you can
move the companion, and it feature-detects a `window.airlockDesktop` bridge for
the hide/quit buttons (so the same page still works opened in a plain browser).

It reuses the exact SSE contract from `GET /investigate/stream`, so the character
narrates the real investigation. The decision is still the rules'; Sargeant Air
only narrates it.
"""

OVERLAY_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Sargeant Air</title>
<style>
  :root{
    --text:#eaf1fb; --muted:#93a4bd; --line:#ffffff14;
    --glass:#0e1622d9; --glass2:#0b111ad9;
    --accent:#6ca8ff; --allow:#37d17a; --flag:#e3ac36; --block:#ff5d57;
    --mood:#2b3a52;
  }
  *{ box-sizing:border-box; }
  html,body{ margin:0; height:100%; background:transparent; overflow:hidden; }
  body{
    font:13.5px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
    color:var(--text); display:flex; justify-content:center; align-items:flex-start;
    -webkit-user-select:none; user-select:none;
  }
  .card{
    width:380px; margin:14px; border-radius:20px; overflow:hidden;
    background:linear-gradient(180deg,var(--glass),var(--glass2));
    border:1px solid #ffffff1f; box-shadow:0 24px 60px #000000a6, 0 2px 0 #ffffff12 inset;
    backdrop-filter:blur(22px) saturate(1.2); -webkit-backdrop-filter:blur(22px) saturate(1.2);
    animation:rise .28s cubic-bezier(.2,.8,.2,1);
  }
  @keyframes rise{ from{opacity:0; transform:translateY(10px) scale(.98)} to{opacity:1; transform:none} }

  /* draggable title bar */
  .bar{
    display:flex; align-items:center; gap:10px; padding:11px 12px 10px;
    -webkit-app-region:drag; border-bottom:1px solid var(--line);
  }
  .bar .mark{ font-size:14px; }
  .bar .title{ font-weight:700; letter-spacing:.2px; font-size:13px; }
  .bar .sub{ color:var(--muted); font-size:11px; margin-left:2px; }
  .bar .sp{ flex:1; }
  .wbtn{
    -webkit-app-region:no-drag; width:22px; height:22px; border-radius:7px; border:1px solid #ffffff1f;
    background:#ffffff10; color:var(--muted); cursor:pointer; font-size:12px; line-height:1;
    display:grid; place-items:center;
  }
  .wbtn:hover{ background:#ffffff1c; color:var(--text); }

  .hero{ position:relative; padding:16px 16px 6px; display:flex; flex-direction:column; align-items:center; }
  .aura{
    position:absolute; top:-6px; left:50%; transform:translateX(-50%);
    width:220px; height:150px; border-radius:50%; filter:blur(42px); opacity:.5;
    background:var(--mood); transition:background .5s ease; pointer-events:none;
  }
  .char{ position:relative; width:132px; height:132px; z-index:1; }
  .char > svg, .char > .art{ position:absolute; inset:0; width:100%; height:100%; }
  .char svg{ display:block; }
  /* Character art (drops in from /assets/air). Hidden until it loads; the SVG is
     the fallback. Same idle/work/shake motion applies whichever is showing. */
  .art{ display:none; object-fit:contain; transform-origin:50% 92%; animation:idle 3.6s ease-in-out infinite; }
  .working .art{ animation:work 1.05s ease-in-out infinite; }
  .alert .art{ animation:shake .5s ease-in-out infinite; }
  .bob{ transform-origin:50% 92%; animation:idle 3.6s ease-in-out infinite; }
  .working .bob{ animation:work 1.05s ease-in-out infinite; }
  .alert .bob{ animation:shake .5s ease-in-out infinite; }
  @keyframes idle{ 0%,100%{transform:translateY(0)} 50%{transform:translateY(-4px)} }
  @keyframes work{ 0%,100%{transform:translateY(0) rotate(-1.2deg)} 50%{transform:translateY(-3px) rotate(1.2deg)} }
  @keyframes shake{ 0%,100%{transform:translateX(0)} 25%{transform:translateX(-3px)} 75%{transform:translateX(3px)} }
  .glass-prop{ opacity:0; transition:opacity .25s; }
  .working .glass-prop{ opacity:1; animation:sweep 1.7s ease-in-out infinite; }
  @keyframes sweep{ 0%,100%{transform:translate(0,0) rotate(0)} 50%{transform:translate(7px,5px) rotate(7deg)} }
  .sweat{ opacity:0; }
  .alert .sweat{ opacity:1; animation:drip 1.1s ease-in infinite; }
  @keyframes drip{ 0%{transform:translateY(0);opacity:0} 30%{opacity:1} 100%{transform:translateY(12px);opacity:0} }

  .bubble{
    z-index:1; margin-top:4px; min-height:34px; text-align:center; color:var(--text);
    font-size:13px; padding:0 6px; max-width:320px;
  }

  .go-row{ display:flex; gap:7px; padding:8px 14px 12px; -webkit-app-region:no-drag; }
  .go-row input{
    background:#ffffff10; border:1px solid #ffffff1f; color:var(--text); border-radius:10px;
    padding:9px 11px; font-size:13px; min-width:0;
  }
  .go-row input.pkg{ flex:1 1 auto; } .go-row input.ver{ flex:0 0 78px; }
  .go-row input:focus{ outline:none; border-color:var(--accent); background:#ffffff16; }
  .go-row button{
    background:var(--accent); color:#04101f; border:0; border-radius:10px; padding:9px 15px;
    font-weight:700; font-size:13px; cursor:pointer;
  }
  .go-row button:disabled{ opacity:.5; cursor:default; }

  .chips{ display:flex; gap:7px; flex-wrap:wrap; padding:0 14px 10px; -webkit-app-region:no-drag; }
  .chip{
    background:#ffffff0e; border:1px solid #ffffff1f; color:var(--muted);
    border-radius:18px; padding:5px 11px; font-size:11.5px; cursor:pointer;
  }
  .chip:hover{ color:var(--text); border-color:var(--accent); }
  .chip.warn{ color:#e6c979; border-color:#e3ac3633; }
  .chip.warn:hover{ border-color:var(--flag); color:#f0d78f; }
  .chip.danger{ color:#ff9a96; border-color:#ff5d5733; }
  .chip.danger:hover{ border-color:var(--block); color:#ffb3af; }

  .steps{ list-style:none; margin:0; padding:2px 10px 10px; max-height:186px; overflow:auto; }
  .steps::-webkit-scrollbar{ width:8px; } .steps::-webkit-scrollbar-thumb{ background:#ffffff1f; border-radius:8px; }
  .step{ display:flex; gap:9px; align-items:flex-start; padding:7px 8px; border-radius:10px; border:1px solid transparent; animation:pop .22s ease; }
  .step+.step{ margin-top:3px; }
  @keyframes pop{ from{opacity:0; transform:translateY(5px)} to{opacity:1} }
  .step .dot{ flex:0 0 auto; width:8px; height:8px; border-radius:50%; margin-top:5px; background:var(--accent); box-shadow:0 0 0 3px #6ca8ff22; }
  .step.done .dot{ background:var(--allow); box-shadow:0 0 0 3px #37d17a22; }
  .step.bad{ background:#ff5d5714; border-color:#ff5d5738; }
  .step.bad .dot{ background:var(--block); box-shadow:0 0 0 3px #ff5d5722; }
  .step .k{ font-size:12.5px; font-weight:600; }
  .step.bad .k{ color:#ff8985; }
  .step .d{ color:var(--muted); font-size:11.5px; word-break:break-word; }
  .empty{ color:var(--muted); text-align:center; padding:16px 10px; font-size:12px; }

  .verdict{ display:none; padding:0 12px 14px; -webkit-app-region:no-drag; }
  .verdict.show{ display:block; animation:pop .26s ease; }
  .vbar{ display:flex; align-items:center; gap:10px; padding:11px 13px; border-radius:13px; border:1px solid #ffffff1f; }
  .v-ALLOW{ background:#37d17a1c; border-color:#37d17a44; } .v-FLAG{ background:#e3ac361c; border-color:#e3ac3644; } .v-BLOCK{ background:#ff5d571f; border-color:#ff5d5755; }
  .vbadge{ font-weight:800; letter-spacing:.4px; font-size:13px; padding:5px 11px; border-radius:8px; color:#04101f; }
  .v-ALLOW .vbadge{ background:var(--allow); } .v-FLAG .vbadge{ background:var(--flag); } .v-BLOCK .vbadge{ background:var(--block); }
  .vmeta{ font-size:11.5px; color:var(--muted); } .vmeta b{ color:var(--text); }
  .vrec{ padding:9px 4px 2px; font-size:12px; color:var(--muted); }
</style>
</head>
<body>
  <div class="card" id="card">
    <div class="bar">
      <span class="mark">&#128737;&#65039;</span>
      <span class="title">Sargeant Air</span>
      <span class="sub">airlock</span>
      <span class="sp"></span>
      <button class="wbtn" id="hide" title="Hide (Esc)">&#8211;</button>
      <button class="wbtn" id="quit" title="Quit">&#215;</button>
    </div>

    <div class="hero" id="hero">
      <div class="aura" id="aura"></div>
      <div class="char">
        <img class="art" id="art" alt="Sargeant Air" />
        <svg id="svgchar" viewBox="0 0 132 132" aria-label="Sargeant Air">
          <defs>
            <linearGradient id="cap" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0" stop-color="#22344c"/><stop offset="1" stop-color="#152234"/>
            </linearGradient>
            <linearGradient id="skin" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0" stop-color="#f3c8a0"/><stop offset="1" stop-color="#e3ad82"/>
            </linearGradient>
          </defs>
          <g class="bob">
            <!-- shoulders -->
            <path d="M20 132 q46 -40 92 0 Z" fill="#1c3350"/>
            <path d="M52 120 h28 l-4 12 h-20 Z" fill="#25436a"/>
            <!-- badge -->
            <path d="M66 122 l2.4 4.9 5.4 .8 -3.9 3.8 .9 5.4 -4.8 -2.5 -4.8 2.5 .9 -5.4 -3.9 -3.8 5.4 -.8 Z" fill="#ffd24a"/>
            <!-- neck -->
            <rect x="58" y="92" width="16" height="16" rx="5" fill="#e0a67c"/>
            <!-- head -->
            <circle cx="66" cy="70" r="27" fill="url(#skin)"/>
            <!-- ears -->
            <circle cx="39" cy="71" r="5" fill="#e0a67c"/><circle cx="93" cy="71" r="5" fill="#e0a67c"/>
            <!-- jaw shade -->
            <path d="M48 84 q18 14 36 0 q-18 8 -36 0 Z" fill="#d99a70" opacity=".5"/>
            <!-- aviator shades -->
            <g id="shades">
              <rect x="44" y="64" width="18" height="12" rx="6" fill="#0e1622"/>
              <rect x="70" y="64" width="18" height="12" rx="6" fill="#0e1622"/>
              <rect x="61" y="66" width="10" height="3" rx="1.5" fill="#0e1622"/>
              <rect x="46" y="66" width="7" height="3.5" rx="1.5" fill="#3a5f86" opacity=".8"/>
              <rect x="72" y="66" width="7" height="3.5" rx="1.5" fill="#3a5f86" opacity=".8"/>
            </g>
            <!-- mustache -->
            <path d="M52 82 q14 7 28 0 q-14 4 -28 0 Z" fill="#6f4a2c"/>
            <!-- mouth -->
            <path id="mouth" d="M57 86 q9 5 18 0" stroke="#7a3b32" stroke-width="2.4" fill="none" stroke-linecap="round"/>
            <!-- cap -->
            <path d="M39 56 q27 -26 54 0 Z" fill="url(#cap)"/>
            <rect x="36" y="53" width="60" height="9" rx="4.5" fill="#182838"/>
            <path d="M34 62 q32 10 64 0 q-4 7 -32 7 q-28 0 -32 -7 Z" fill="#0f1c2b"/>
            <rect x="56" y="40" width="20" height="12" rx="3" fill="#20344c"/>
            <path d="M66 42 l1.8 3.6 4 .6 -2.9 2.8 .7 4 -3.6 -1.9 -3.6 1.9 .7 -4 -2.9 -2.8 4 -.6 Z" fill="#ffd24a"/>
            <!-- sweat -->
            <circle class="sweat" cx="95" cy="66" r="3.4" fill="#8fd6ff"/>
          </g>
          <!-- magnifier -->
          <g class="glass-prop">
            <circle cx="98" cy="92" r="12" fill="#a9d4ff26" stroke="#9cc9ff" stroke-width="2.5"/>
            <rect x="107" y="101" width="14" height="4" rx="2" transform="rotate(40 107 101)" fill="#9cc9ff"/>
          </g>
        </svg>
      </div>
      <div class="bubble" id="bubble">Press the hotkey any time. Give me a package and I'll go look. I never run its code.</div>
    </div>

    <div class="go-row">
      <input class="pkg" id="pkg" placeholder="package (e.g. left-pad)" autocomplete="off" autofocus />
      <input class="ver" id="ver" placeholder="version" autocomplete="off" />
      <button id="go">Go</button>
    </div>
    <div class="chips">
      <button class="chip" data-p="left-pad" data-v="1.3.0">left-pad (safe)</button>
      <button class="chip warn" data-p="fast-json-parse" data-v="2.0.1">fast-json-parse (suspicious)</button>
      <button class="chip danger" data-p="chalk-themes" data-v="1.0.0">chalk-themes (malware)</button>
    </div>

    <ul class="steps" id="steps"></ul>

    <div class="verdict" id="verdict">
      <div class="vbar" id="vbar">
        <span class="vbadge" id="vbadge"></span>
        <span class="vmeta" id="vmeta"></span>
      </div>
      <div class="vrec" id="vrec"></div>
    </div>
  </div>

<script>
const $=id=>document.getElementById(id);
const hero=$('hero'), steps=$('steps'), bubble=$('bubble'), aura=$('aura'), go=$('go');
let es=null;

// Character art from /assets/air, with the SVG as the fallback. The art layer
// swaps pose by state; a missing pose falls back to idle, and if no art is
// present at all the placeholder SVG stays.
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

const MOOD={ idle:'#2b3a52', work:'#255a9c', alert:'#9c3a2a', ALLOW:'#1f7a44', FLAG:'#9c7420', BLOCK:'#9c2f2c' };
const LINES={
  registry_metadata:"Let's see who published this and how old it is.",
  downloads:"Checking how many people actually use it.",
  osv_advisories:"Cross-checking the known-malware database.",
  typosquat:"Is this name pretending to be a popular package?",
  fetch_tarball:"Opening the package to look inside. I don't run it.",
  install_scripts:"Reading the install scripts. Malware loves to hide here.",
  scan_contents:"Scanning the files for network calls, obfuscation, secrets.",
  deobfuscate:"Decoding any hidden payloads to see what they really do."
};
const NICE={ registry_metadata:"registry", downloads:"downloads", osv_advisories:"OSV advisories",
  typosquat:"typosquat", fetch_tarball:"open package", install_scripts:"install scripts",
  scan_contents:"scan contents", deobfuscate:"deobfuscate" };
const BAD=["reveals_remote_code=True","runs_remote_code=True","malicious=True","suspicious=True"];

function mood(m){ aura.style.background=MOOD[m]||MOOD.idle; }
function stage(c){ hero.className='hero'+(c?' '+c:''); }
function say(t){ bubble.textContent=t; }
function esc(s){ return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

function reset(){ steps.innerHTML=''; $('verdict').className='verdict'; stage('working'); mood('work'); setPose('working'); }
function addStep(name){
  const li=document.createElement('li'); li.className='step'; li.id='s-'+name;
  li.innerHTML='<span class="dot"></span><div><div class="k">'+esc(NICE[name]||name)+'</div><div class="d">working...</div></div>';
  steps.appendChild(li); steps.scrollTop=steps.scrollHeight; return li;
}
function danger(name){
  if(name==='deobfuscate') return "a hidden payload decodes to code that fetches and runs a remote script.";
  if(name==='install_scripts') return "an install script fetches a remote resource and runs it.";
  if(name==='osv_advisories') return "it is listed as known malware.";
  if(name==='typosquat') return "the name looks like a typosquat of a popular package.";
  return "this looks off.";
}
function finishStep(name,summary){
  const li=$('s-'+name)||addStep(name);
  const bad=BAD.some(h=>String(summary).includes(h));
  li.classList.add('done'); if(bad) li.classList.add('bad');
  li.querySelector('.d').textContent = bad ? danger(name) : (String(summary).includes(': ')?String(summary).split(': ').slice(1).join(': '):String(summary));
  if(bad){ stage('alert'); mood('alert'); setPose('alert'); say("Wait a second. "+danger(name)); }
}
function verdict(v){
  stage(''); mood(v.decision); setPose(v.decision);
  const box=$('verdict'); box.className='verdict show';
  $('vbar').className='vbar v-'+v.decision;
  $('vbadge').textContent=v.decision;
  $('vmeta').innerHTML='<b>'+esc(v.package||'')+'</b> &middot; conf <b>'+esc(v.confidence||'')+'</b> &middot; by <b>'+esc(v.decided_by||'rule')+'</b>';
  $('vrec').textContent=v.recommended_action||v.reasoning||'';
  const line={ALLOW:"All clear. Nothing dangerous here, you're good to install.",
    FLAG:"Hold on. A few things are worth a human look first.",
    BLOCK:"Stop. This behaves like malware. Do not install it."};
  say(line[v.decision]||v.reasoning||'Done.');
}
function investigate(pkg,ver){
  if(es){ es.close(); es=null; }
  if(!pkg||!ver){ say("I need a package name and a version."); return; }
  go.disabled=true; reset(); say(LINES.registry_metadata);
  es=new EventSource('/investigate/stream?package='+encodeURIComponent(pkg)+'&version='+encodeURIComponent(ver));
  es.addEventListener('tool_started',e=>{ const d=JSON.parse(e.data);
    if(hero.className.indexOf('alert')<0){ stage('working'); mood('work'); setPose('working'); }
    if(LINES[d.name]) say(LINES[d.name]); addStep(d.name); });
  es.addEventListener('tool_result',e=>{ const d=JSON.parse(e.data); finishStep(d.name,d.summary); });
  es.addEventListener('agent_thought',e=>{ const d=JSON.parse(e.data); if(d.text) say(d.text); });
  es.addEventListener('verdict',e=>{ verdict(JSON.parse(e.data)); });
  es.addEventListener('agent_error',e=>{ const d=JSON.parse(e.data); say("Something went wrong: "+(d.message||'')); });
  es.addEventListener('done',()=>{ if(es){es.close(); es=null;} go.disabled=false; });
  es.onerror=()=>{ go.disabled=false; if(es){es.close(); es=null;} };
}

$('go').addEventListener('click',()=>investigate($('pkg').value.trim(),$('ver').value.trim()));
$('ver').addEventListener('keydown',e=>{ if(e.key==='Enter') investigate($('pkg').value.trim(),$('ver').value.trim()); });
$('pkg').addEventListener('keydown',e=>{ if(e.key==='Enter') investigate($('pkg').value.trim(),$('ver').value.trim()); });
document.querySelectorAll('.chip').forEach(c=>c.addEventListener('click',()=>{
  $('pkg').value=c.dataset.p; $('ver').value=c.dataset.v; investigate(c.dataset.p,c.dataset.v); }));

// Desktop bridge (present only inside the Electron companion). Feature-detected
// so the same page still works in a plain browser.
const bridge = window.airlockDesktop;
$('hide').addEventListener('click',()=>bridge ? bridge.hide() : say("(In the desktop app this hides me.)"));
$('quit').addEventListener('click',()=>bridge ? bridge.quit() : say("(In the desktop app this quits me.)"));
document.addEventListener('keydown',e=>{ if(e.key==='Escape' && bridge) bridge.hide(); });
</script>
</body>
</html>"""
