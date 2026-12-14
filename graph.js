'use strict';

// Relationship graph — turns a deep report into an interactive map of the
// target's structure: the origin at the centre, with pages, API endpoints,
// third-party hosts and subdomains grouped under hubs. Rendered as a
// self-contained HTML file with a tiny built-in force-directed layout (no
// libraries, works offline). Purely a visualisation of data already gathered.

function hostOf(u) { try { return new URL(u).host; } catch { return u; } }
function pathOf(u) { try { const p = new URL(u).pathname; return p === '/' ? '/ (home)' : p; } catch { return u; } }

/** Build { nodes, links } from a webrecon report. */
function buildGraph(report) {
  const nodes = [];
  const links = [];
  const seen = new Set();
  const add = (id, label, type, meta) => { if (seen.has(id)) return id; seen.add(id); nodes.push({ id, label, type, meta: meta || {} }); return id; };
  const link = (a, b) => { if (a && b) links.push({ source: a, target: b }); };

  const origin = report.origin || report.target;
  const originId = add('origin', hostOf(origin), 'origin', { url: origin });

  // Pages (direct children of origin).
  const pages = (report.crawl && report.crawl.pages) || [];
  if (pages.length) {
    const pagesHub = add('hub:pages', `Pages (${pages.length})`, 'hub', {});
    link(originId, pagesHub);
    pages.slice(0, 80).forEach((p, i) => {
      const id = add('page:' + i, pathOf(p.url), 'page', { url: p.url, status: p.status, grade: p.grade });
      link(pagesHub, id);
    });
  }

  // API endpoints.
  const eps = [...((report.endpoints && report.endpoints.paths) || []), ...((report.endpoints && report.endpoints.absolute) || [])];
  if (eps.length) {
    const hub = add('hub:api', `APIs (${eps.length})`, 'hub', {});
    link(originId, hub);
    eps.slice(0, 60).forEach((e, i) => link(hub, add('ep:' + i, e, 'endpoint', { ref: e })));
  }

  // Third-party hosts.
  const tp = (report.assets && report.assets.thirdPartyHosts) || [];
  if (tp.length) {
    const hub = add('hub:tp', `Third parties (${tp.length})`, 'hub', {});
    link(originId, hub);
    tp.slice(0, 50).forEach((h, i) => link(hub, add('tp:' + i, h, 'thirdparty', { host: h })));
  }

  // Subdomains (crt.sh).
  const subs = (report.netintel && report.netintel.certTransparency && report.netintel.certTransparency.subdomains) || [];
  if (subs.length) {
    const hub = add('hub:subs', `Subdomains (${subs.length})`, 'hub', {});
    link(originId, hub);
    subs.slice(0, 80).forEach((s, i) => link(hub, add('sub:' + i, s, 'subdomain', { host: s })));
  }

  return { nodes, links, origin, generatedAt: report.analyzedAt || new Date().toISOString() };
}

function escHtml(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function renderGraphHtml(report) {
  const g = buildGraph(report);
  // Escape '<' so no node value can break out of the <script> that holds the
  // graph JSON (e.g. a "</script>" inside an endpoint or hostname).
  const data = JSON.stringify(g).replace(/</g, '\\u003c').replace(/[\u2028\u2029]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4,'0'));
  const title = escHtml(hostOf(g.origin));
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Relationship graph — ${title}</title>
<style>
:root{color-scheme:dark}
html,body{margin:0;height:100%;background:#0b0f17;color:#e5e7eb;font:14px system-ui,-apple-system,Segoe UI,Roboto,sans-serif;overflow:hidden}
#c{display:block;width:100vw;height:100vh;cursor:grab}
#c:active{cursor:grabbing}
.panel{position:fixed;top:14px;left:14px;background:rgba(17,24,39,.9);border:1px solid #263142;border-radius:10px;padding:12px 14px;max-width:280px}
.panel h1{font-size:15px;margin:0 0 4px}
.panel .muted{color:#9ca3af;font-size:12px}
.legend{position:fixed;bottom:14px;left:14px;background:rgba(17,24,39,.9);border:1px solid #263142;border-radius:10px;padding:10px 12px;font-size:12px}
.legend div{margin:3px 0;display:flex;align-items:center;gap:8px}
.dot{width:11px;height:11px;border-radius:50%;display:inline-block}
#tip{position:fixed;pointer-events:none;background:#0f172a;border:1px solid #334155;border-radius:6px;padding:5px 8px;font-size:12px;display:none;max-width:320px;word-break:break-all;z-index:5}
.hint{position:fixed;bottom:14px;right:14px;color:#6b7280;font-size:11px;text-align:right}
a{color:#93c5fd}
</style></head>
<body>
<canvas id="c"></canvas>
<div class="panel"><h1>🕸️ ${title}</h1><div class="muted" id="stat"></div></div>
<div class="legend" id="legend"></div>
<div id="tip"></div>
<div class="hint">drag nodes · scroll to zoom · drag canvas to pan<br>webrecon — made by <a href="https://meetdave.tech" target="_blank" rel="noopener">Meet Dave</a></div>
<script>
const G = ${data};
// Node labels/URLs come from the scanned (untrusted) site — escape before any
// innerHTML so a crafted endpoint/host can't inject markup into this page.
function esc(s){ return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];}); }
function tipFor(n){ var d=n.meta.url||n.meta.ref||n.meta.host||n.label; var x=n.meta.status?(' · '+esc(n.meta.status)+(n.meta.grade?' · '+esc(n.meta.grade):'')):''; return '<b>'+esc(n.type)+'</b><br>'+esc(d)+x; }
const COLORS = { origin:'#f59e0b', hub:'#64748b', page:'#3b82f6', endpoint:'#a855f7', thirdparty:'#ef4444', subdomain:'#10b981' };
const SIZE = { origin:16, hub:10, page:6, endpoint:5, thirdparty:6, subdomain:5 };
const cv = document.getElementById('c'), ctx = cv.getContext('2d');
let W, H, DPR = Math.min(devicePixelRatio||1, 2);
function resize(){ W=innerWidth; H=innerHeight; cv.width=W*DPR; cv.height=H*DPR; ctx.setTransform(DPR,0,0,DPR,0,0); }
addEventListener('resize', resize); resize();

const idx = new Map();
G.nodes.forEach((n,i)=>{ idx.set(n.id,i); n.x=W/2+(Math.random()-.5)*300; n.y=H/2+(Math.random()-.5)*300; n.vx=0; n.vy=0; });
const links = G.links.map(l=>({s:idx.get(l.source), t:idx.get(l.target)})).filter(l=>l.s!=null&&l.t!=null);
const deg = G.nodes.map(()=>0); links.forEach(l=>{deg[l.s]++;deg[l.t]++;});

let scale=1, panX=0, panY=0;
function tick(){
  const N=G.nodes.length;
  // repulsion
  for(let i=0;i<N;i++){ const a=G.nodes[i];
    for(let j=i+1;j<N;j++){ const b=G.nodes[j];
      let dx=a.x-b.x, dy=a.y-b.y, d2=dx*dx+dy*dy||0.01; if(d2>90000) continue;
      const f=1800/d2, d=Math.sqrt(d2); const fx=dx/d*f, fy=dy/d*f;
      a.vx+=fx; a.vy+=fy; b.vx-=fx; b.vy-=fy;
    }
  }
  // springs
  for(const l of links){ const a=G.nodes[l.s], b=G.nodes[l.t];
    let dx=b.x-a.x, dy=b.y-a.y, d=Math.sqrt(dx*dx+dy*dy)||0.01;
    const L=(G.nodes[l.s].type==='origin'||G.nodes[l.t].type==='origin')?120:70;
    const f=(d-L)*0.015; const fx=dx/d*f, fy=dy/d*f;
    a.vx+=fx; a.vy+=fy; b.vx-=fx; b.vy-=fy;
  }
  // gravity to center + integrate
  for(const n of G.nodes){
    if(n===drag) continue;
    n.vx+=(W/2-n.x)*0.0008; n.vy+=(H/2-n.y)*0.0008;
    n.vx*=0.86; n.vy*=0.86; n.x+=n.vx; n.y+=n.vy;
  }
}
function draw(){
  ctx.clearRect(0,0,W,H);
  ctx.save(); ctx.translate(panX,panY); ctx.scale(scale,scale);
  ctx.strokeStyle='rgba(148,163,184,.18)'; ctx.lineWidth=1;
  for(const l of links){ const a=G.nodes[l.s], b=G.nodes[l.t]; ctx.beginPath(); ctx.moveTo(a.x,a.y); ctx.lineTo(b.x,b.y); ctx.stroke(); }
  for(const n of G.nodes){ const r=SIZE[n.type]||5;
    ctx.beginPath(); ctx.arc(n.x,n.y,r,0,7); ctx.fillStyle=COLORS[n.type]||'#888'; ctx.fill();
    if(n.type==='origin'||n.type==='hub'||n===hover){ ctx.fillStyle='#e5e7eb'; ctx.font=(n.type==='origin'?'bold 13px':'12px')+' system-ui'; ctx.fillText(n.label, n.x+r+4, n.y+4); }
  }
  ctx.restore();
}
let hover=null, drag=null, dragGrab=null, panning=false, px, py;
function toWorld(mx,my){ return { x:(mx-panX)/scale, y:(my-panY)/scale }; }
function pick(mx,my){ const w=toWorld(mx,my); let best=null,bd=14/scale;
  for(const n of G.nodes){ const d=Math.hypot(n.x-w.x,n.y-w.y); if(d<Math.max(bd,(SIZE[n.type]||5))){ if(!best||d<bd){best=n;bd=d;} } } return best; }
cv.addEventListener('mousemove',e=>{
  const mx=e.clientX,my=e.clientY;
  if(drag){ const w=toWorld(mx,my); drag.x=w.x-dragGrab.x; drag.y=w.y-dragGrab.y; drag.vx=drag.vy=0; }
  else if(panning){ panX+=mx-px; panY+=my-py; px=mx; py=my; }
  else { hover=pick(mx,my); const tip=document.getElementById('tip');
    if(hover){ tip.style.display='block'; tip.style.left=(mx+12)+'px'; tip.style.top=(my+12)+'px';
      tip.innerHTML=tipFor(hover); }
    else tip.style.display='none'; }
});
cv.addEventListener('mousedown',e=>{ const n=pick(e.clientX,e.clientY);
  if(n){ drag=n; const w=toWorld(e.clientX,e.clientY); dragGrab={x:w.x-n.x,y:w.y-n.y}; }
  else { panning=true; px=e.clientX; py=e.clientY; } });
addEventListener('mouseup',()=>{ drag=null; panning=false; });
cv.addEventListener('wheel',e=>{ e.preventDefault(); const f=e.deltaY<0?1.1:0.9; const mx=e.clientX,my=e.clientY;
  panX=mx-(mx-panX)*f; panY=my-(my-panY)*f; scale*=f; },{passive:false});

document.getElementById('stat').textContent = G.nodes.length+' nodes · '+links.length+' links · '+new Date(G.generatedAt).toLocaleString();
document.getElementById('legend').innerHTML = Object.entries({origin:'Origin',hub:'Group',page:'Page',endpoint:'API endpoint',thirdparty:'Third party',subdomain:'Subdomain'})
  .map(([k,v])=>'<div><span class="dot" style="background:'+COLORS[k]+'"></span>'+v+'</div>').join('');
(function loop(){ for(let i=0;i<2;i++) tick(); draw(); requestAnimationFrame(loop); })();
</script>
</body></html>`;
}

module.exports = { buildGraph, renderGraphHtml };
