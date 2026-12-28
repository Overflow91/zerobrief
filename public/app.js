// ZeroBrief app: the website's views, reading live data through data.js.
import {api as dataApi,refresh,status as DS,onStatus,ECOSYSTEMS} from "./data.js";
import {PROVIDERS,loadCfg,saveCfg,forget,models,ownBrief} from "./ai.js";
import {brRate,ptFam} from "./rules.js";

var ICO={overview:"M3 3h7v9H3zM14 3h7v5h-7zM14 12h7v9h-7zM3 16h7v5H3z",cves:"M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01",new:"M12 2v4M12 18v4M4.9 4.9l2.8 2.8M16.3 16.3l2.8 2.8M2 12h4M18 12h4M4.9 19.1l2.8-2.8M16.3 7.7l2.8-2.8",exploited:"M12 2c1 4 5 5.5 5 10a5 5 0 0 1-10 0c0-2 1-3.5 2-4.5 0 2 1 3 2 3 0-3-1-5 1-8.5z",watch:"M1 12s4-8 11-8 11 8 11 8-4 8-11 8S1 12 1 12zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",news:"M4 4h13v16H6a2 2 0 0 1-2-2zM17 8h3v10a2 2 0 0 1-2 2M8 8h5M8 12h5M8 16h3",brief:"M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M8 13h8M8 17h8",trivia:"M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3M12 17h.01M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z",flag:"M4 22V4s1.5-1 5-1 5 2 8 2 3-1 3-1v11s-1 1-3 1-5-2-8-2-5 1-5 1",packages:"M21 8l-9-5-9 5 9 5 9-5zM3 8v8l9 5 9-5V8M12 13v8",lookup:"M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3",trends:"M3 3v18h18M7 15l4-4 3 3 6-7",breaches:"M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4M12 15v2"};
var TABS=[["overview","Overview"],["cves","All CVEs"],["new","New (48h)"],["exploited","Exploited"],["trends","Trends"],["breaches","Breaches"],["watch","Watchlist"],["news","News"],["brief","Daily brief"],["trivia","Trivia"],["flag","Flagged"],["lookup","Lookup"],["packages","Packages"]];
var S={tab:"overview",sev:"",patch:"",kev:false,sort:"recent",page:1,q:"",nq:"",src:"",kq:"",kpage:1,ransom:false,xv:"kev",wpage:1,rows:[],tk:0,epss:{}};
function $(i){return document.getElementById(i)}
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})}
function safeUrl(u){return /^https:\/\//.test(u||"")?u:""}
function enc(s){return encodeURIComponent(s||"")}
// Saved items are used only if they are the kind of thing expected, so damaged or tampered storage can't break the page.
function ls(k,d){try{var v=JSON.parse(localStorage.getItem(k)||"null");return v===null||(d!==null&&(typeof v!==typeof d||Array.isArray(v)!==Array.isArray(d)))?d:v}catch(e){return d}}
function lsSet(k,v){try{localStorage.setItem(k,JSON.stringify(v))}catch(e){}}
function tz(){try{return Intl.DateTimeFormat().resolvedOptions().timeZone||"UTC"}catch(e){return "UTC"}}
function fmt(s){if(!s)return "";var d=new Date(s);if(isNaN(d))return String(s);var o={year:"numeric",month:"short",day:"numeric",hour:"2-digit",minute:"2-digit",timeZoneName:"short"};try{o.timeZone=tz();return d.toLocaleString(undefined,o)}catch(e){o.timeZone="UTC";return d.toLocaleString("en-GB",o)}}
function fdate(s){if(!s)return "";var d=new Date(s.length===10?s+"T00:00:00Z":s);try{return d.toLocaleDateString(undefined,{year:"numeric",month:"short",day:"numeric",timeZone:s.length===10?"UTC":tz()})}catch(e){return s}}
function ago(s){var m=Math.round((Date.now()-new Date(s))/6e4);if(m<60)return m+"m ago";if(m<1440)return Math.round(m/60)+"h ago";return Math.round(m/1440)+"d ago"}
function ic(k){return '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="'+ICO[k]+'"/></svg>'}
async function api(p){var j=await dataApi(p);if(j&&j.error&&p.indexOf("/api/cve/")!==0)throw new Error(j.error);return j}
// theme
function applyTheme(){var t=ls("theme","");if(t)document.documentElement.setAttribute("data-theme",t);else document.documentElement.removeAttribute("data-theme")}
applyTheme();
$("th").onclick=function(){var cur=document.documentElement.getAttribute("data-theme")||(matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light");lsSet("theme",cur==="dark"?"light":"dark");applyTheme()};
// watchlist and flags
function W(){return ls("watch",[]).filter(function(x){return typeof x==="string"})}
function setW(a){lsSet("watch",a)}
function wmatch(c){var t=((c.title||"")+" "+(c.affected||"")+" "+(c.description||"")).toLowerCase();return W().some(function(w){return w.toLowerCase().split(/\s+/).every(function(x){return t.indexOf(x)>=0})})}
function nkey(n){return n.url||n.title}
function flags(){var a=ls("cvef",[]),b=ls("cvef_bak",[]),seen={},out=[];a.concat(b).forEach(function(n){var k=n&&nkey(n);if(typeof k!=="string")return;if(!seen[k]){seen[k]=1;out.push(n)}});return out}
function saveFlags(f){lsSet("cvef",f);lsSet("cvef_bak",f)}
try{if(navigator.storage&&navigator.storage.persist)navigator.storage.persist()}catch(e){}
// shared renderers
function sevB(c){return '<span class="b s-'+esc(c.severity)+'">'+esc(c.severity)+(c.cvss?" "+esc(c.cvss):"")+'</span>'}
function patchB(c){return c.patch==="Available"?'<span class="b ok">Patch available</span>':c.patch==="None yet"?'<span class="b no">No patch yet</span>':'<span class="b">Patch unknown</span>'}
function epssB(id){return '<span data-ep="'+esc(id)+'"></span>'}
function epssHtml(e){if(!e)return "";var v=e.e*100,cls=v>=10?"e-hi":v>=1?"e-md":"";return '<span class="b '+cls+'" title="Probability of exploitation in the next 30 days (FIRST EPSS)">EPSS '+(v>=1?v.toFixed(1):v.toFixed(2))+'%</span>'}
function kevB(k){return k.severity&&k.severity!=="Unknown"?sevB(k):""}
function cveCard(c,i){return '<div class="card cve" data-sev="'+esc(c.severity)+'" data-i="'+i+'"><div class="cve-h"><span class="mono">'+esc(c.id)+'</span>'+sevB(c)+(c.kev?'<span class="b ex">Exploited</span>':'')+epssB(c.id)+patchB(c)+'<span class="b ty">'+esc(c.type)+'</span>'+(wmatch(c)?'<span class="b w">Watchlist</span>':'')+'<time>'+esc(fmt(c.published))+'</time></div><div class="cve-t">'+esc(c.title)+'</div><div class="cve-a"><span>Affects</span>'+esc(c.affected)+'</div><p class="cve-d">'+esc(c.description)+'</p></div>'}
async function hydrateEpss(rows){
 var ids=rows.map(function(c){return c.id}).filter(function(id){return !(id in S.epss)});
 for(var i=0;i<ids.length;i+=30){try{var r=await api("/api/epss?ids="+ids.slice(i,i+30).join(","));ids.slice(i,i+30).forEach(function(id){S.epss[id]=r[id]||null})}catch(e){}}
 document.querySelectorAll("[data-ep]").forEach(function(el){var e=S.epss[el.getAttribute("data-ep")];if(e)el.outerHTML=epssHtml(e)});
}
function pager(page,total,more,attr,mx,cap){
 attr=attr||"p";var h='<button class="chip" '+(page>1?'data-'+attr+'="'+(page-1)+'"':'disabled')+'>‹ Prev</button>';
 if(total!=null){if(cap&&more)total=Math.max(total,page*25+1);var pages=Math.min(mx||1e6,Math.max(1,Math.ceil(total/25))),set={},last=0;[1,pages,page-1,page,page+1].forEach(function(x){if(x>=1&&x<=pages)set[x]=1});
  Object.keys(set).map(Number).sort(function(a,b){return a-b}).forEach(function(x){if(x-last>1)h+='<span class="stat">…</span>';h+='<button class="chip '+(x===page?"on":"")+'" data-'+attr+'="'+x+'">'+x.toLocaleString()+'</button>';last=x});
  h+='<button class="chip" '+(page<pages?'data-'+attr+'="'+(page+1)+'"':'disabled')+'>Next ›</button><span class="stat">'+(cap?'2,000+':total.toLocaleString())+' results</span>'+(pages>3&&attr==="p"?'<input type="number" id="pj" min="1" max="'+pages+'" placeholder="Go to page">':'');
 }else h+='<span class="stat">Page '+page+'</span><button class="chip" '+(more?'data-'+attr+'="'+(page+1)+'"':'disabled')+'>Next ›</button>';
 return '<div class="pg">'+h+'</div>'}
function head(t,s){return '<h1>'+t+'</h1><p class="sub">'+s+'</p>'}
function loading(n){var h="";for(var i=0;i<(n||4);i++)h+='<div class="sk" style="margin-bottom:10px"></div>';return h}
function setView(h){$("view").innerHTML=h}
function nav(){var wc=W().length;$("nav").innerHTML=TABS.map(function(t){return '<button class="nav '+(S.tab===t[0]?"on":"")+'" data-t="'+t[0]+'">'+ic(t[0])+t[1]+(t[0]==="watch"&&wc?'<span class="cnt" style="background:var(--acs);color:var(--ac)">'+wc+'</span>':'')+'</button>'}).join("");navShow()}
// Keep the open tab in view in the phone menu, which scrolls sideways.
function navShow(){var n=$("nav"),o=n.querySelector(".on");if(o&&n.scrollWidth>n.clientWidth)n.scrollLeft=o.offsetLeft-n.offsetLeft-(n.clientWidth-o.offsetWidth)/2}
// views
async function vOverview(tk){
 setView(head("Overview","Today’s vulnerabilities, exploitation activity and headlines at a glance.")+loading(3));
 var o=await api("/api/overview"),wl=W(),wc=null,wr=null;
 if(wl.length){try{var wj=await api("/api/watch?days=7&t="+enc(wl.join("|")));wc=wj.total;wr=wj.rows}catch(e){}}
 var kx=o.seen&&o.seen.k,bx=o.seen&&o.seen.b;
 if(tk!==S.tk)return;
 var since="";
 if(kx&&bx){
  var L={wk:wl.join("|"),k:kx.map(function(x){return x[0]}),b:bx.map(function(x){return x[0]+"|"+x[1]}),w:wr?wr.map(function(x){return x.id}):wl.length?null:[]},p=sinceRoll(ls("zb_seen",null),L,Date.now()),tb=function(){return "breaches"};lsSet("zb_seen",p);
  since=sinceCard(p,[["Exploited","exploited",L.k,kx.map(function(x){return x[1]}),"data-cve"],["Breaches","breaches",L.b,bx.map(function(x){return x[0]}),"data-t",tb],["Watchlist","watch",L.w||[],(wr||[]).map(function(x){return x.title}),"data-cve",null,wl.length&&!wr]],p.base?fmt(p.base.at):"");
 }
 var by={},tot=0;o.last24.forEach(function(x){by[x.sev]=x.c;tot+=x.c});
 var h=head("Overview","Today’s vulnerabilities, exploitation activity and headlines at a glance.")+since+'<div class="kpis">'+
  '<div class="card kpi" data-t="new"><div class="l">New CVEs · 24h</div><div class="v">'+tot.toLocaleString()+'</div><div class="s">'+(by[1]||0)+' high · '+(by[2]||0)+' medium</div></div>'+
  '<div class="card kpi k-crit" data-go="crit"><div class="l">Critical · 24h</div><div class="v">'+(by[0]||0)+'</div><div class="s">CVSS 9.0 and above</div></div>'+
  '<div class="card kpi k-kev" data-t="exploited"><div class="l">Newly exploited · 7 days</div><div class="v">'+o.kevNew7+'</div><div class="s">Added to CISA KEV</div></div>'+
  '<div class="card kpi k-w" data-t="watch"><div class="l">Watchlist · 7 days</div><div class="v">'+(wl.length?(wc==null?"–":wc):"–")+'</div><div class="s">'+(wl.length?wl.length+" watched term"+(wl.length>1?"s":""):"Add products you use")+'</div></div></div>';
 h+='<div class="g2"><div class="card"><div class="ch"><h2>Newly exploited</h2><a href="#exploited">CISA KEV →</a></div>'+(o.kevLatest.map(function(k){var nw=(Date.now()-new Date(k.added+"T00:00:00Z"))<8*864e5;return '<div class="li" data-cve="'+esc(k.id)+'"><div class="m"><div class="t">'+esc(k.vendor+" "+k.product)+'</div><div class="x"><span class="mono">'+esc(k.id)+'</span> · '+esc(k.name)+'</div></div>'+kevB(k)+(nw?'<span class="b ex">New</span>':'')+(k.ransom?'<span class="b no">Ransomware</span>':'')+'<span class="x">'+esc(fdate(k.added))+'</span></div>'}).join("")||'<div class="empty">Loading the catalog…</div>')+'</div>';
 h+='<div class="card"><div class="ch"><h2>Highest exploit likelihood</h2><a href="#exploited" data-xv="epss">EPSS →</a></div>'+(o.epssTop.map(function(e){var v=e.epss*100;return '<div class="li" data-cve="'+esc(e.id)+'"><div class="m"><div class="t">'+esc(e.cve?e.cve.title:(e.kev?e.kev.name:e.id))+'</div><div class="x"><span class="mono">'+esc(e.id)+'</span>'+(e.kev?' · <b style="color:var(--crit)">Exploited</b>':'')+'</div><div class="bar"><i style="width:'+Math.max(2,v).toFixed(1)+'%"></i></div></div><span class="mono" style="color:var(--high)">'+v.toFixed(1)+'%</span></div>'}).join("")||'<div class="empty">No EPSS scores are available right now.</div>')+'</div></div>'+(o.todo&&Array.isArray(o.todo.items)?todoCard(o.todo.items):"");
 h+='<div class="g2"><div class="card"><div class="ch"><h2>Today’s brief</h2><a href="#brief">Read →</a></div><div class="pad">'+(o.brief?'<div class="t" style="font-weight:600;margin-bottom:6px">'+esc(o.brief.title)+'</div><div style="color:var(--mu);font-size:14px">'+esc(o.brief.overview)+'</div>':'<div class="empty">The brief is generated daily at 00:00 UTC.</div>')+'</div></div>';
 h+='<div class="card"><div class="ch"><h2>Latest headlines</h2><a href="#news">All news →</a></div>'+(o.news.map(function(n){return '<div class="li" data-u="'+esc(safeUrl(n.url))+'"><div class="m"><div class="t">'+esc(n.title)+'</div><div class="x">'+esc(n.source)+' · '+esc(ago(n.published))+'</div></div></div>'}).join("")||'<div class="empty">No headlines yet.</div>')+'</div></div>';
 setView(h);
}
async function vCves(tk){
 if(!$("cvl")){setView(head("All CVEs","Every CVE published in the last 6 months, newest first. Live from NVD.")+'<div class="bar2"><label class="search">'+ic("lookup")+'<input id="q" placeholder="Search products, keywords or a CVE ID" value="'+esc(S.q)+'"></label><div class="seg" id="sortseg"></div><span id="flbt"></span></div><div class="bar2 flw'+(FLO?" o":"")+'" id="fl"></div><div id="cvl"></div>')}
 $("sortseg").innerHTML=[["recent","Most recent"],["sev","Severity"]].map(function(x){return '<button data-so="'+x[0]+'" class="'+(S.sort===x[0]?"on":"")+'">'+x[1]+'</button>'}).join("");
 function ch(arr,at,cur){return arr.map(function(x){return '<button class="chip '+(cur===x?"on":"")+'" data-'+at+'="'+x+'">'+(x||"All")+'</button>'}).join("")}
 $("flbt").innerHTML=flBtn((S.sev?1:0)+(S.kev?1:0));
 $("fl").innerHTML='<div class="chips"><span class="lbl">Severity</span>'+ch(["","Critical","High","Medium","Low"],"s",S.sev)+'</div><button class="chip '+(S.kev?"on":"")+'" data-kevt="1">Exploited only</button>';
 $("cvl").innerHTML=(DS.waiting?'<div class="note">Waiting for NVD. It allows 5 requests every 30 seconds, so this can take a few seconds.</div>':'')+loading(5);
 var r;try{r=await api("/api/cves?sev="+enc(S.sev)+"&kev="+(S.kev?1:"")+"&sort="+S.sort+"&q="+enc(S.q)+"&page="+S.page)}catch(e){if(tk===S.tk)$("cvl").innerHTML='<div class="err">'+esc(e.message)+'</div>';return}
 if(tk!==S.tk)return;S.rows=r.rows;
 $("cvl").innerHTML=(r.note?'<div class="note">'+esc(r.note)+'</div>':'')+(S.sort==="sev"?'<div class="note">Severity order applies to the CVEs on this page.</div>':'')+(r.rows.length?'<div class="list">'+r.rows.map(cveCard).join("")+'</div>'+pager(S.page,r.total,r.more,'p',r.maxPage,r.capped)+(r.maxPage&&S.page>=r.maxPage?'<div class="note">That’s as far as this list goes. Add a filter or search to see others.</div>':''):'<div class="empty">No CVEs match these filters.</div>');
 hydrateEpss(r.rows);
}
async function vNew(tk){
 setView(head("New CVEs","Published in the last 48 hours, grouped by severity with the highest scores first.")+loading(5));
 var r=await api("/api/new");if(tk!==S.tk)return;S.rows=r.rows;var cur="",h="";
 r.rows.forEach(function(c,i){if(c.severity!==cur){cur=c.severity;h+='<h2 style="margin:18px 0 10px">'+esc(cur)+'</h2>'}h+=cveCard(c,i)});
 setView(head("New CVEs","Published in the last 48 hours, grouped by severity with the highest scores first.")+(r.total>150?'<div class="note">Showing the top 150 of '+r.total.toLocaleString()+' CVEs published in the last 48 hours.</div>':'')+(h?'<div class="list">'+h+'</div>':'<div class="empty">No new CVEs in the last 48 hours yet.</div>'));
 hydrateEpss(r.rows);
}
async function vExploited(tk){
 var top=head("Exploited","Vulnerabilities attackers are using now (CISA KEV), and those most likely to be exploited next (FIRST EPSS).")+'<div class="bar2"><div class="seg">'+[["kev","Known exploited (CISA KEV)"],["epss","Highest EPSS"]].map(function(x){return '<button data-xv="'+x[0]+'" class="'+(S.xv===x[0]?"on":"")+'">'+x[1]+'</button>'}).join("")+'</div></div>';
 if(S.xv==="epss"){
  setView(top+loading(4));var e=await api("/api/epsstop");if(tk!==S.tk)return;
  setView(top+'<div class="note">Top CVE-'+esc(e.year||"")+' vulnerabilities by EPSS: the estimated probability of exploitation in the next 30 days. Updated daily.</div><div class="card">'+((e.items||[]).map(function(x){var v=x.epss*100;return '<div class="li" data-cve="'+esc(x.id)+'"><div class="m"><div class="t">'+esc(x.cve?x.cve.title:(x.kev?x.kev.name:x.id))+'</div><div class="x"><span class="mono">'+esc(x.id)+'</span>'+(x.cve?' · '+esc(x.cve.affected):'')+(x.kev?' · <b style="color:var(--crit)">Exploited</b>':'')+'</div><div class="bar"><i style="width:'+Math.max(2,v).toFixed(1)+'%"></i></div></div><div style="text-align:right"><div class="mono" style="color:var(--high)">'+v.toFixed(1)+'%</div><div class="x">top '+(100-x.pct*100).toFixed(2)+'%</div></div></div>'}).join("")||'<div class="empty">No EPSS scores are available right now.</div>')+'</div>');
  return;
 }
 if(!$("kvl"))setView(top+'<div class="bar2"><label class="search">'+ic("lookup")+'<input id="kq" placeholder="Search vendor, product or CVE ID" value="'+esc(S.kq)+'"></label><button class="chip '+(S.ransom?"on":"")+'" data-rans="1">Used in ransomware</button></div><div id="kvl"></div>');
 $("kvl").innerHTML=loading(4);
 var r=await api("/api/kev?q="+enc(S.kq)+"&ransom="+(S.ransom?1:"")+"&page="+S.kpage);if(tk!==S.tk)return;
 $("kvl").innerHTML=(r.meta?'<div class="note">CISA catalog: '+(r.meta.count||0).toLocaleString()+' known exploited vulnerabilities · last updated '+esc(fdate(r.meta.released))+'. US federal agencies must remediate by the due date. Entries marked “Attack steps” explain how attackers use them.</div>':'')+(r.rows.length?'<div class="list">'+r.rows.map(function(k){var nw=(Date.now()-new Date(k.added+"T00:00:00Z"))<8*864e5;return '<div class="card cve" data-sev="Critical" data-cve="'+esc(k.id)+'"><div class="cve-h"><span class="mono">'+esc(k.id)+'</span>'+kevB(k)+(nw?'<span class="b ex">New</span>':'')+(k.ransom?'<span class="b no">Ransomware</span>':'')+(k.atk?'<span class="b ty">Attack steps</span>':'')+epssB(k.id)+'<time>Added '+esc(fdate(k.added))+'</time></div><div class="cve-t">'+esc(k.name)+'</div><div class="cve-a"><span>Affects</span>'+esc(k.vendor+" "+k.product)+'</div><p class="cve-d">'+esc(k.descr)+'</p><p class="cve-d" style="margin-top:4px"><b>Action:</b> '+esc(k.action)+' <b>Due:</b> '+esc(fdate(k.due))+'</p></div>'}).join("")+'</div>'+pager(S.kpage,r.total,false,"kp"):'<div class="empty">No matching entries.</div>');
 hydrateEpss(r.rows.map(function(k){return {id:k.id}}));
}
async function vWatch(tk){
 var wl=W(),sug=["Microsoft","Fortinet","Cisco","Ivanti","Palo Alto Networks","WordPress","Apache","Linux kernel","VMware","Citrix"].filter(function(x){return wl.indexOf(x)<0}).slice(0,8);
 var top=head("Watchlist","Products and vendors you care about. Matching CVEs are highlighted everywhere and listed here, newest first, along with breaches at those companies.")+'<div class="card pad" style="margin-bottom:14px">'+wBox("Type a product or service, e.g. iPhone")+'<div class="chips">'+(wl.map(function(w,i){return '<span class="wt">'+esc(w)+'<button data-wr="'+i+'" title="Remove">×</button></span>'}).join("")||'<span class="stat">Nothing watched yet. Try:</span>')+(sug.length?'<span class="stat" style="margin-left:8px">Suggestions:</span>'+sug.map(function(s){return '<button class="chip" data-ws="'+esc(s)+'">+ '+esc(s)+'</button>'}).join(""):'')+'</div><p class="stat" style="margin:10px 0 0">Saved on this device only.</p></div><div id="wl"></div>';
 setView(top);
 if(!wl.length){$("wl").innerHTML='<div class="empty">Add something above to see matching CVEs.</div>';return}
 $("wl").innerHTML='<div class="note">Searching NVD for each watched name. NVD allows 5 requests every 30 seconds, so the first search can take a minute. Results are kept for 30 minutes.</div>'+loading(4);
 var r=await api("/api/watch?t="+enc(wl.join("|"))+"&page="+S.wpage);if(tk!==S.tk)return;S.rows=r.rows;
 $("wl").innerHTML=wbHtml(r.br||[])+(r.rows.length?'<div class="list">'+r.rows.map(cveCard).join("")+'</div>'+pager(S.wpage,r.total,r.more,"wp",0,r.capped):'<div class="empty">No CVEs match your watchlist yet.</div>');
 hydrateEpss(r.rows);
}
async function vNews(tk,flagged){
 var src=flagged?null:await api("/api/sources");
 var items=flagged?flags():await api("/api/news?q="+enc(S.nq)+"&src="+enc(S.src));if(tk!==S.tk)return;S.news=items;
 var fl=flags(),h=flagged?head("Flagged","Articles you’ve flagged. They’re kept permanently on this device."):head("News","The latest security news and government advisories from the past day, going further back on quiet days such as weekends.")+'<div class="bar2"><label class="search">'+ic("lookup")+'<input id="nq" placeholder="Search headlines" value="'+esc(S.nq)+'"></label><select id="src" class="ib" style="padding:8px 10px"><option value="">All sources</option>'+(src.all||src.feeds).map(function(f){return '<option'+(S.src===f?" selected":"")+'>'+esc(f)+'</option>'}).join("")+'</select></div>';
 h+=items.length?'<div class="list">'+items.map(function(n){var k=nkey(n),on=fl.some(function(x){return nkey(x)===k});return '<div class="card pad" style="cursor:pointer" data-u="'+esc(safeUrl(n.url))+'"><div class="cve-h"><span class="b src">'+esc(n.source)+'</span><time style="margin-left:0">'+esc(fmt(n.published))+'</time><button class="flag '+(on?"on":"")+'" data-f="'+esc(k)+'">'+(on?"⚑ Flagged":"⚐ Flag")+'</button></div><div class="cve-t">'+esc(n.title)+'</div><p class="cve-d">'+esc(n.summary)+'</p></div>'}).join("")+'</div>':'<div class="empty">'+(flagged?"No flagged articles yet. Use Flag on a news item to keep it here.":"No recent news matches.")+'</div>';
 if(src){var st=src.status||{},bad=src.feeds.filter(function(f){return st[f]&&st[f].err}),okc=src.feeds.filter(function(f){return st[f]&&st[f].ok&&!st[f].err}).length;h+='<p class="srcs">'+okc+' of '+src.feeds.length+' sources updated'+(bad.length?' · unavailable: '+bad.map(function(f){return esc(f)+" ("+esc(st[f].err)+")"}).join(", "):'')+'. Feeds are re-read every 15 minutes.</p>'}
 setView(h);
}
function briefArt(b,sub){
 var links=(b.links||[]).filter(function(l){return safeUrl(l.url)});
 return '<article class="card art"><h1>'+esc(b.title)+'</h1><p class="sub">'+sub+'</p>'+(b.err?'<div class="note">The AI summary couldn’t be generated this time, so this brief lists the top headlines instead. It tries again at the next daily refresh.</div>':'')+'<p style="font-size:16px">'+esc(b.overview)+'</p>'+b.events.map(function(e){var f=e.from||[];return '<h3>'+esc(e.heading)+'</h3>'+(f.length?'<p class="sub" style="margin:0 0 8px">'+(f.length>1?'Reported by '+f.slice(0,-1).map(esc).join(", ")+' and '+esc(f[f.length-1]):'Reported by '+esc(f[0])+'. No second source found')+'</p>':'')+atkChips(e.tech)+(e.paragraphs||[]).map(function(p){return '<p>'+esc(p)+'</p>'}).join("")}).join("")+(links.length?'<h3>Sources and links</h3><ol>'+links.map(function(l){return '<li><a href="'+esc(l.url)+'" target="_blank" rel="noopener noreferrer">'+esc(l.title||l.url)+'</a></li>'}).join("")+'</ol>':'')+'<p class="stat" style="margin-top:18px">Written by AI from the linked sources. Numbers and CVE IDs are checked against those sources automatically, but a source can be wrong. Check before acting.</p></article>';
}
function aiPanel(){
 var c=S.ai||loadCfg()||{provider:"ollama",model:"",key:"",remember:false};S.ai=c;var p=PROVIDERS[c.provider],list=S.aiModels||(c.model?[c.model]:[]);
 var st='width:100%;padding:9px 12px';
 return '<details class="card pad" id="aid" style="max-width:760px;margin-top:14px"'+(S.aiOpen?" open":"")+'><summary style="cursor:pointer;font-weight:600">Use your own AI (optional)</summary>'+
 '<p class="cve-d" style="-webkit-line-clamp:unset">Write a brief whenever you like with an AI you already have. The headlines go straight from this device to that service. Paid services may charge you for each brief.</p>'+
 '<div class="kv"><label for="aip">Service</label><select id="aip" class="ib" style="'+st+'">'+Object.keys(PROVIDERS).map(function(k){return '<option value="'+k+'"'+(k===c.provider?" selected":"")+'>'+esc(PROVIDERS[k].name)+'</option>'}).join("")+'</select>'+
 (p.key?'<label for="aik">API key</label><input id="aik" type="password" class="ib" style="'+st+'" autocomplete="off" spellcheck="false" value="'+esc(c.key||"")+'"><span></span><label style="font-size:13px"><input type="checkbox" id="air"'+(c.remember?" checked":"")+'> Remember on this device. Leave this off on a shared computer.</label>':'')+
 '<label for="aim">Model</label><select id="aim" class="ib" style="'+st+'">'+(list.length?list.map(function(m){return '<option'+(m===c.model?" selected":"")+'>'+esc(m)+'</option>'}).join(""):'<option value="">Load the list first</option>')+'</select></div>'+
 '<div class="bar2" style="margin-bottom:0"><button class="btn g" id="ail">Load models</button><button class="btn" id="aig">Write my brief</button><button class="ib" id="aix">Forget my AI</button></div><div id="aie" role="status">'+(S.aiMsg?'<p class="'+(S.aiBad?"err":"cve-d")+'" style="-webkit-line-clamp:unset">'+esc(S.aiMsg)+'</p>':'')+'</div>'+
 (c.provider==="ollama"?'<p class="cve-d" style="-webkit-line-clamp:unset">Ollama is free and keeps everything on this computer. Set its OLLAMA_ORIGINS setting to <span class="mono">'+esc(location.origin)+'</span>, then restart Ollama. Don’t use *, which would let any website use it.</p>':'')+'</details>'}
async function vBrief(tk){
 var bv=S.bview||"day";setView(briefSeg(bv)+loading(3));
 if(bv!=="day"){
  var x=await api(bv==="patch"?"/api/patch":"/api/recap");if(tk!==S.tk)return;
  setView(briefSeg(bv)+(bv==="patch"?ptHtml(x):x&&x.events?briefArt(x,'The five biggest stories of the 7 days to '+esc(fmt(x.generated))+'. Written every Monday.'):'<div class="empty">The first weekly recap appears after the next daily refresh. A new one is written every Monday.</div>'));return;
 }
 var own=ls("ownbrief",{}),b=null;if(!Array.isArray(own.events))own=null;try{b=await api("/api/brief")}catch(e){if(!own)throw e}if(tk!==S.tk)return;
 var mine=own&&S.by!=="shared",cur=mine?own:b;
 setView(briefSeg(bv)+(own?'<div class="seg" style="margin-bottom:14px"><button data-by="mine" class="'+(mine?"on":"")+'">My brief</button><button data-by="shared" class="'+(mine?"":"on")+'">Daily brief</button></div>':'')+(cur&&cur.events?briefArt(cur,'Generated '+esc(fmt(cur.generated))+(mine?' by '+esc(own.by):'')+' from the latest security news'):head("Daily brief","")+'<div class="empty">The brief is generated daily at 00:00 UTC.</div>')+aiPanel());
}
function aiRead(){var c=S.ai||{};c={provider:$("aip").value,key:$("aik")?$("aik").value.trim():"",model:$("aim").value,remember:!!($("air")&&$("air").checked)};S.ai=c;return c}
function aiShow(m,bad){S.aiMsg=m;S.aiBad=bad;S.aiOpen=true;var el=$("aid");if(el)el.outerHTML=aiPanel()}
async function aiRun(job,wait){
 if(S.aiBusy)return;S.aiBusy=true;var c=aiRead();aiShow(wait);["ail","aig","aix"].forEach(function(i){if($(i))$(i).disabled=true});
 try{await job(c)}catch(e){aiShow(e.message,true)}finally{S.aiBusy=false;["ail","aig","aix"].forEach(function(i){if($(i))$(i).disabled=false})}
}
document.addEventListener("click",function(e){
 var t=e.target.closest("#ail,#aig,#aix");if(!t)return;
 if(t.id==="ail")aiRun(async function(c){S.aiModels=await models(c);if(S.aiModels.indexOf(c.model)<0)c.model=S.aiModels[0];saveCfg(c);aiShow(S.aiModels.length+" models found. Choose one, then write your brief.")},"Loading models…");
 if(t.id==="aig")aiRun(async function(c){var b=await ownBrief(c,await api("/api/news"));saveCfg(c);lsSet("ownbrief",b);S.by="mine";S.bview="day";S.aiMsg="";S.aiOpen=false;if(S.tab==="brief"){show();window.scrollTo(0,0)}},"Writing your brief. This can take a minute or two…");
 if(t.id==="aix"){forget();try{localStorage.removeItem("ownbrief")}catch(x){}S.ai=null;S.aiModels=null;aiShow("Your key, model choice and brief were removed from this device.");show()}
});
document.addEventListener("change",function(e){if(e.target.id==="aip"){S.ai={provider:e.target.value,model:"",key:"",remember:false};S.aiModels=null;aiShow("")}});
// MITRE ATT&CK: only real technique numbers become links.
function atkUrl(k){return /^T\d{4}(\.\d{3})?$/.test(k)?"https://attack.mitre.org/techniques/"+k.replace(".","/")+"/":""}
function atkBox(a){
 if(!Array.isArray(a)||a.length!==3)return "";
 var r=[["How they get in",a[0]],["What it lets them do",a[1]],["What they can do next",a[2]]].filter(function(x){return Array.isArray(x[1])&&x[1].length});if(!r.length)return "";
 return '<div class="atk"><h2>How attackers use this</h2>'+r.map(function(x){return '<h4>'+x[0]+'</h4><ul>'+x[1].map(function(t){var u=atkUrl(t[0]);return '<li>'+esc(String(t[2]).charAt(0).toUpperCase()+String(t[2]).slice(1))+(u?' <a href="'+u+'" target="_blank" rel="noopener noreferrer">'+esc(t[1])+'</a>':'')+'</li>'}).join("")+'</ul>'}).join("")+'<p class="atk-n">From MITRE ATT&amp;CK® and links published by MITRE’s Center for Threat-Informed Defense in July 2025. They show what has been reported, not every way it can be used. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.</p></div>';
}
function atkChips(a){a=(Array.isArray(a)?a:[]).filter(function(t){return Array.isArray(t)&&atkUrl(t[0])}).slice(0,2);return a.length?'<p class="tech"><span>Attack method</span>'+a.map(function(t){return '<a class="b ty" href="'+atkUrl(t[0])+'" target="_blank" rel="noopener noreferrer" title="Attackers '+esc(t[2])+'">'+esc(t[1])+'</a>'}).join("")+'</p>':""}
// ---- small extras shared by the website and the app
// Tap-to-explain terms: the first mention of each on a page gets a dotted underline.
var GL=[["CVSS","A score from 0 to 10 for how serious a flaw is. 9 and above is critical."],["EPSS","The estimated chance that attackers will use a flaw in the next 30 days."],["KEV","CISA’s list of flaws that attackers are known to be using. KEV is short for Known Exploited Vulnerabilities."],["CISA","The US government’s cyber security agency."],["NVD","The US government’s public database of security flaws."],["CWE","A standard list of the types of mistake that cause security flaws."],["CVE","A public ID for one specific security flaw, so everyone can refer to the same one.",/\bCVEs?\b(?!-)/],["Zero-day","A flaw attackers use before a fix is available.",/\bzero[- ]days?\b/i],["Remote code execution","An attacker can run their own programs on your device over a network.",/\bremote code execution\b|\bRCE\b/i],["Cross-site scripting","An attacker can run their own code in the web pages other people see.",/\bcross-site scripting\b|\bXSS\b/i],["SQL injection","An attacker can send commands to a website’s database, often to read or change its data.",/\bSQL injection\b/i],["Privilege escalation","An attacker who already has some access can gain more, such as full control.",/\b(?:elevation of privileges?|privilege escalation)\b/i],["Denial of service","An attack that crashes or overloads something so nobody can use it.",/\bdenial[- ]of[- ]service\b|\bDDoS\b/i],["Memory corruption","A flaw that lets an attacker damage a program’s memory, which can crash it or let them take over.",/\bmemory corruption\b/i],["Buffer overflow","Too much data is written into a small space, which can crash a program or let an attacker take over.",/\bbuffer overflow\b/i],["Path traversal","An attacker can reach files outside the folder they should be limited to.",/\b(?:path|directory) traversal\b/i],["Server-side request forgery","An attacker can trick a server into contacting other systems for them.",/\bserver-side request forgery\b|\bSSRF\b/i],["Authentication bypass","An attacker can get past the sign-in step.",/\bauthentication bypass\b/i],["Command injection","An attacker can slip their own system commands into an app.",/\bcommand injection\b/i],["Information disclosure","A flaw that shows people data they shouldn’t see.",/\binformation disclosure\b/i],["Ransomware","Harmful software that locks files or steals data, then demands payment.",/\bransomware\b/i],["Phishing","Fake messages that trick people into giving away information or access.",/\bphishing\b/i],["Malware","Any software made to cause harm.",/\bmalware\b/i],["Infostealer","Harmful software that quietly takes saved passwords and other data.",/\binfostealers?\b/i],["Botnet","A group of infected devices that an attacker controls together.",/\bbotnets?\b/i],["Backdoor","A hidden way into a system that skips the normal sign-in.",/\bbackdoors?\b/i],["Web shell","A hidden page on a web server that lets an attacker control it.",/\bweb ?shells?\b/i],["Supply chain attack","Attackers break into a supplier or its software to reach that supplier’s customers.",/\bsupply[- ]chain (?:attack|compromise)s?\b/i],["Proof of concept","Working example code that shows how a flaw can be used.",/\bproof[- ]of[- ]concept\b/i],["Multi-factor authentication","A second check when signing in, such as a code from your phone.",/\bmulti-?factor authentication\b|\bMFA\b/i],["Credential stuffing","Trying passwords leaked from one site on many other sites.",/\bcredential stuffing\b/i]].map(function(g){return [g[0],g[1],g[2]||new RegExp("\\b"+g[0]+"\\b")]});
var GLSKIP="a,button,summary,input,textarea,select,label,h1,.mono,.q,.kpi,.nav,.seg,.gl,.atk-n,.srcs";
function glPass(root){
 if(!root)return;var have={},w=document.createTreeWalker(root,4),n,L=[];
 root.querySelectorAll("[data-gl]").forEach(function(e){have[e.dataset.gl]=1});
 while((n=w.nextNode())&&L.length<3000)if(n.nodeValue.length>2)L.push(n);
 L.forEach(function(t){
  if(!t.parentElement||t.parentElement.closest(GLSKIP))return;
  for(;;){
   var b=null;GL.forEach(function(g,i){if(have[i])return;var m=g[2].exec(t.nodeValue);if(m&&(!b||m.index<b.m.index))b={i:i,m:m}});
   if(!b)return;have[b.i]=1;
   var r=t.splitText(b.m.index),rest=r.splitText(b.m[0].length),e=document.createElement("button");
   e.type="button";e.className="gl";e.dataset.gl=b.i;e.setAttribute("aria-label",b.m[0]+": what does this mean?");e.textContent=b.m[0];r.replaceWith(e);t=rest;
  }
 });
}
function glShow(i){
 var g=GL[i],p=document.getElementById("glp");if(!g)return;
 if(!p){p=document.createElement("div");p.id="glp";p.setAttribute("role","status");document.body.appendChild(p)}
 p.textContent="";var b=document.createElement("b"),s=document.createElement("span"),x=document.createElement("button");
 b.textContent=g[0];s.textContent=g[1];x.type="button";x.className="ib";x.dataset.glx="1";x.textContent="Close";p.append(b,s,x);p.className="on";
}
function glHide(){var p=document.getElementById("glp");if(p)p.className=""}
function glStart(ids){
 var go=function(e){
  if(e.type==="keydown"&&e.key==="Escape"){glHide();return}
  var t=e.target.closest&&e.target.closest("[data-gl],[data-glx]");
  if(!t){if(e.type==="click")glHide();return}
  if(e.type==="keydown"&&e.key!=="Enter"&&e.key!==" ")return;
  e.preventDefault();e.stopPropagation();if(t.dataset.glx)glHide();else glShow(+t.dataset.gl);
 };
 document.addEventListener("click",go,true);document.addEventListener("keydown",go,true);
 ids.forEach(function(id){var r=document.getElementById(id),q=0;if(!r)return;
  new MutationObserver(function(){if(q)return;q=1;requestAnimationFrame(function(){q=0;glPass(r)})}).observe(r,{childList:true,subtree:true});glPass(r)});
}
// New since your last visit. A visit ends after 30 minutes away. Lists hold IDs, newest first, and stay on this device.
function sinceRoll(p,L,now){
 if(!p||typeof p!=="object"||!p.cur)p={base:null,cur:null,t:0};
 if(p.cur&&now-p.t>18e5){p.base=p.cur;p.base.at=p.t}
 var c={wk:L.wk};["k","b","w"].forEach(function(x){c[x]=L[x]?L[x].slice(0,100):(p.cur&&p.cur[x]||[])});
 return {base:p.base,cur:c,t:now};
}
function sinceNew(b,l){
 if(!Array.isArray(b))return [];var s={},last=-1;b.forEach(function(x){s["$"+x]=1});l=l.slice(0,100);
 l.forEach(function(x,i){if(s["$"+x])last=i});
 return l.map(function(x,i){return i}).filter(function(i){return !s["$"+l[i]]&&(last<0?true:i<last)});
}
// cols: [title, tab, ids, names, attribute that opens an item, unit]
function sinceCard(p,cols,when){
 if(!p.base)return '<div class="card pad since"><h2>New since your last visit</h2><p class="sm" style="margin:4px 0 0">From your next visit, this shows new exploited flaws, data breaches and watchlist matches.</p></div>';
 var any=0,h=cols.map(function(c){
  if(c[0]==="Watchlist"&&(!p.cur.wk||p.base.wk!==p.cur.wk))return '<div><h3>Watchlist</h3><p class="sm">'+(p.cur.wk?"You changed your watchlist, so new matches show from your next visit.":"Add the products you use to see new matches here.")+'</p></div>';
  if(c[6])return '<div><h3>'+c[0]+'</h3><p class="sm">Couldn’t check this right now.</p></div>';
  var k={Exploited:"k",Breaches:"b",Watchlist:"w"}[c[0]],n=sinceNew(p.base[k],c[2]);any+=n.length;
  return '<div><h3>'+c[0]+' <span class="cnt">'+(n.length>=c[2].length&&n.length>=25?n.length+"+":n.length)+'</span></h3>'+(n.length?'<ul>'+n.slice(0,3).map(function(i){return '<li><button type="button" class="lnk" '+c[4]+'="'+esc(c[5]?c[5](c[2][i]):c[2][i])+'">'+esc(c[3][i])+'</button></li>'}).join("")+'</ul>'+(n.length>3?'<button type="button" class="ib" data-t="'+c[1]+'">See all</button>':''):'<p class="sm">Nothing new</p>')+'</div>'}).join("");
 return '<div class="card pad since"><h2>New since your last visit</h2><p class="sm" style="margin:2px 0 10px">'+(any?"":"Nothing new. ")+'Your last visit was '+esc(when)+'.</p><div class="g3">'+h+'</div></div>';
}
// ---- "Worth doing today" card. Ticks and device choices stay on this device.
var TDG=[["ios","iPhone or iPad"],["android","Android"],["windows","Windows"],["mac","Mac"],["linux","Linux"]],TDL={now:["now","Do this now"],soon:["soon","Do this soon"],calm:["calm","When you can"]};
var TDH={
 ios:[["Open Settings, then General, then Software Update.","Install the update it offers. Charge your device and use Wi-Fi.","Turn on Automatic Updates there, so the next one installs itself."],"https://support.apple.com/HT204204"],
 mac:[["Open the Apple menu, then System Settings, General, then Software Update.","Install the update it offers, and restart if asked.","Turn on automatic updates there."],"https://support.apple.com/HT201541"],
 android:[["Open Settings and search for “software update” or “system update”.","Install the update it offers. The maker decides when each phone gets it, so yours may arrive later.","Open the Play Store and update your apps too."],"https://support.google.com/android/answer/7680439"],
 windows:[["Open Start, then Settings, then Windows Update.","Choose Check for updates and install everything it offers.","Restart when asked. Some fixes don’t work until you do."],"https://support.microsoft.com/windows/update-windows-3c5ae7fc-9fb6-9af1-1984-b5e0412c556a"],
 office:[["Open Word or Excel, then choose File, then Account.","Choose Update Options, then Update Now.","On a Mac, open the Help menu and choose Check for Updates."]],
 chrome:[["In Chrome, open the three-dot menu, then Help, then About Google Chrome. In Edge, it’s Help and feedback, then About Microsoft Edge.","Let it update, then choose Relaunch. Your tabs come back.","On a phone, update the browser in the App Store or Play Store."],"https://support.google.com/chrome/answer/95414"],
 firefox:[["Open the Firefox menu, then Help, then About Firefox.","Let it update, then choose Restart to update."]],
 linux:[["Open your software updater and install everything it offers.","Restart, so the new version is the one running."]],
 acrobat:[["Open Acrobat or Reader, then the Help menu, then Check for updates."]],
 winrar:[["WinRAR doesn’t update itself. Download the newest version from the maker’s own website, win-rar.com.","If you no longer need it, uninstall it."]],
 "7zip":[["7-Zip doesn’t update itself. Download the newest version from the maker’s own website, 7-zip.org.","If you no longer need it, uninstall it."]],
 router:[["Find the model name on the label under your router.","If it matches, open the router’s app or settings page and look for a firmware update."]],
 app:[["Open the App Store or Play Store, search for the app, and choose Update.","On a computer, check for updates in the app’s own menu.","Turn on automatic app updates."]]
};
var TDI=[],TDO={};
function tdGet(k,d){try{var v=JSON.parse(localStorage.getItem(k)||"null");return v&&typeof v==="object"?v:d}catch(e){return d}}
function tdSet(k,v){try{localStorage.setItem(k,JSON.stringify(v))}catch(e){}}
function tdDay(d){return new Date(d+"T00:00:00Z").toLocaleDateString(undefined,{day:"numeric",month:"long",timeZone:"UTC"})}
function tdText(x){
 var u=x.v?" The newest version is "+x.v+".":"";
 if(x.t==="stop")return ["Stop using "+x.n+", if you have one","Attackers are using a flaw in it, and it no longer gets fixes."];
 if(x.t==="eol")return ["Move on from "+x.n,(Date.parse(x.d)>Date.now()?"Security fixes end on ":"Security fixes ended on ")+tdDay(x.d)+". If your PC runs it, install the next version from Windows Update."];
 if(x.t==="br")return [x.n+": check your account",(x.c?"If you’ve used it, your details may be out. A breach affected about "+(x.c>=1e6?(x.c/1e6).toFixed(x.c<1e7?1:0).replace(/\.0$/,"")+" million":x.c.toLocaleString())+" people or records.":"If you’ve used it, your details may be out. How many people are affected isn’t known yet.")];
 if(x.l==="now")return ["Update "+x.n+(x.k==="router"?", if you have one":""),"Attackers are using a flaw in "+(x.k==="router"?"it":"older versions")+"."+u];
 return ["Update "+x.n,x.m?(x.k==="android"?"Google released "+x.m+"’s security fixes. ":"Microsoft released "+x.m+"’s security fixes. ")+"No need to rush, but don’t leave it.":(x.v?"Version "+x.v+" came out on "+tdDay(x.d)+".":"A new version is out.")+" Updates usually include security fixes."];
}
function tdSteps(x){
 var a=function(u,t){return '<a href="'+esc(u)+'" target="_blank" rel="noopener noreferrer">'+t+'</a>'},s,ln=[];
 if(x.t==="br"){s=actSteps(x.kinds);if(x.h)ln.push(a("https://haveibeenpwned.com/","Check if your email is in it"));ln.push('<button type="button" class="lnk" data-tdt="1">See this breach</button>')}
 else if(x.t==="stop")s=["Check the model name on the label under your router.","If it matches, replace it with a model that still gets updates.","Until then, turn off remote access in its settings."];
 else{var h=x.t==="eol"?TDH.windows:TDH[x.k]||TDH.app;s=h[0];ln.push(a(h[1]||GU,"Official help"))}
 x.cve.filter(function(c){return /^CVE-\d{4}-\d{4,7}$/.test(c)}).slice(0,1).forEach(function(c){ln.push(a("https://nvd.nist.gov/vuln/detail/"+c,"About the flaw"))});
 return '<ol>'+s.map(function(t){return '<li>'+esc(t)+'</li>'}).join("")+'</ol><p class="do-n">'+ln.join(" · ")+'</p>';
}
function tdRow(x,done){
 var t=tdText(x),l=x.t==="stop"?["now","Stop using"]:x.t==="br"&&x.l==="calm"?["calm","Stay alert"]:TDL[x.l]||TDL.calm;
 return '<li class="'+l[0]+(done?" dn":"")+'"><label><input type="checkbox" data-td="'+esc(x.id)+'"'+(done?" checked":"")+' aria-label="Done: '+esc(t[0])+'"></label>'
  +(done?'<span><b>'+esc(t[0])+'</b></span>':'<details class="tdx" data-tdo="'+esc(x.id)+'"'+(TDO[x.id]?" open":"")+'><summary><b>'+esc(t[0])+'</b><span class="b">'+l[1]+'</span></summary><p>'+esc(t[1])+'</p>'+tdSteps(x)+'</details>')+'</li>';
}
function tdInner(){
 var off=tdGet("zb_dev",{}),dn=tdGet("zb_done",{}),day=new Date().toISOString().slice(0,10),A=TDI.filter(function(x){return x&&x.e>=day&&!off[x.g]}),L=A.filter(function(x){return !dn[x.id]}),D=A.filter(function(x){return dn[x.id]});
 return '<h2>Worth doing today</h2><p class="sm">Choose one for steps.</p>'
  +(L.length?'<ul>'+L.slice(0,3).map(function(x){return tdRow(x)}).join("")+'</ul>':'<p class="ok">'+(D.length?"All done. Nice work.":"Nothing urgent today. Keep automatic updates turned on.")+'</p>')
  +'<div class="tdf">'+(L.length>3?'<details class="do" data-tdo="more"'+(TDO.more?" open":"")+'><summary>'+(L.length-3)+' more</summary><ul>'+L.slice(3).map(function(x){return tdRow(x)}).join("")+'</ul></details>':'')
  +'<details class="do" data-tdo="dev"'+(TDO.dev?" open":"")+'><summary>My devices</summary><p>Choose what you have, and the list leaves out the rest.</p><div class="chips">'+TDG.map(function(g){return '<button type="button" class="chip '+(off[g[0]]?"":"on")+'" data-tdv="'+g[0]+'" aria-pressed="'+!off[g[0]]+'">'+g[1]+'</button>'}).join("")+'</div></details>'
  +(D.length?'<details class="do" data-tdo="done"'+(TDO.done?" open":"")+'><summary>'+D.length+' done</summary><ul>'+D.map(function(x){return tdRow(x,1)}).join("")+'</ul></details>':'')+'</div>';
}
function todoCard(items){TDI=Array.isArray(items)?items:[];return '<section class="card pad todo" id="todo">'+tdInner()+'</section>'}
function tdDraw(sel){var c=$("todo");if(!c)return;c.innerHTML=tdInner();var f=sel&&c.querySelector(sel)||c.querySelector("summary");if(f)f.focus({preventScroll:true})}
document.addEventListener("toggle",function(e){var k=e.target.getAttribute&&e.target.getAttribute("data-tdo");if(k)TDO[k]=e.target.open},true);
document.addEventListener("change",function(e){
 var k=e.target.getAttribute&&e.target.getAttribute("data-td");if(!k)return;
 var d=tdGet("zb_done",{}),n={},now=Date.now();Object.keys(d).forEach(function(x){if(now-d[x]<60*864e5)n[x]=d[x]});if(e.target.checked)n[k]=now;else delete n[k];tdSet("zb_done",n);tdDraw("ul input[data-td]")});
document.addEventListener("click",function(e){
 var t=e.target.closest&&e.target.closest("[data-tdv],[data-tdt]");if(!t)return;e.stopPropagation();
 if(t.hasAttribute("data-tdt")){tdOpen();return}
 var o=tdGet("zb_dev",{}),g=t.getAttribute("data-tdv");if(o[g])delete o[g];else o[g]=1;tdSet("zb_dev",o);tdDraw('[data-tdv="'+g+'"]')},true);
function tdOpen(){go("breaches")}
function rateB(r){return r[0]?'<span class="b s-'+{High:"Critical",Medium:"Medium",Low:"Low"}[r[0]]+'" title="Our rating, from what’s known so far: '+esc(r[1])+'">'+r[0]+' impact</span>':'<span class="b" title="The reports don’t say clearly enough what was exposed">Impact not known yet</span>'}
// Phone filters: one button that opens the filter row. Wide screens always show the row.
var FLO=false;
function flBtn(n){return '<button type="button" class="chip flb'+(n?" on":"")+'" data-fl="1" aria-expanded="'+FLO+'">Filters'+(n?" · "+n:"")+'</button>'}
document.addEventListener("click",function(e){
 var t=e.target.closest&&e.target.closest("[data-fl],[data-hi]");if(!t)return;e.stopPropagation();
 if(t.hasAttribute("data-hi")){hiSet();return}
 FLO=!FLO;t.setAttribute("aria-expanded",String(FLO));document.querySelectorAll(".flw").forEach(function(x){x.classList.toggle("o",FLO)})},true);
function hiB(on){return '<button type="button" class="chip '+(on?"on":"")+'" data-hi="1" aria-pressed="'+!!on+'">High impact only</button>'}
function brNote(){return '<div class="note brn">The impact label is ZeroBrief’s own rating, not an official score. <details class="do" data-tdo="brn"'+(TDO.brn?" open":"")+'><summary>How this works</summary><ul>'
 +'<li><b>High impact:</b> passwords, card or bank details, ID or health information were exposed.</li><li><b>Medium impact:</b> birth dates, home addresses, phone numbers or contact details were exposed, or 1 million or more people are affected.</li><li><b>Low impact:</b> no highly sensitive data is known to be exposed. Ratings use what’s known so far, so they can change.</li>'
 +'<li><b>In Have I Been Pwned:</b> the stolen data is loaded there, so you can <a href="https://haveibeenpwned.com/" target="_blank" rel="noopener noreferrer">check your own email</a>.</li></ul></details></div>'}
function hiSet(){S.hi=!S.hi;S.bpage=1;show()}
// Patch Tuesday page
function ptHtml(p){
 var day=function(t){return new Date(t).toLocaleDateString(undefined,{day:"numeric",month:"long",year:"numeric",timeZone:"UTC"})};
 if(!p||!p.last)return '<div class="empty">The Patch Tuesday summary can’t be loaded right now.</div>';
 var nx='<p class="sub">The next one is '+esc(day(p.next))+'.</p>';
 if(!p.total)return '<article class="card art"><h1>Patch Tuesday, '+esc(day(p.last))+'</h1>'+nx+'<div class="empty">Microsoft’s fixes haven’t reached the CVE list yet.</div></article>';
 return '<article class="card art"><h1>Patch Tuesday, '+esc(day(p.last))+'</h1><p class="sub">Microsoft’s monthly security fixes. The next one is '+esc(day(p.next))+'.</p>'
  +'<p style="font-size:16px">Microsoft fixed <b>'+p.total.toLocaleString()+'</b> flaws, <b>'+p.crit.toLocaleString()+'</b> of them critical. '+(p.ex?'Attackers are known to be using <b>'+p.ex+'</b> of them.':'None are on CISA’s list of flaws attackers are using.')+'</p>'
  +'<h3>What to do</h3><p>On a home computer, open Windows Update and install everything it offers. If you manage several devices, start with the list below.</p>'
  +(p.first.length?'<h3>Install these first</h3><p class="sub" style="margin:0 0 8px">Flaws attackers are already using come first, then the highest scores.</p><div class="card">'+p.first.map(function(c){return '<div class="li" data-pc="'+esc(c.id)+'"><div class="m"><div class="t">'+esc(c.title)+'</div><div class="x"><span class="mono">'+esc(c.id)+'</span> · '+esc(ptFam(c.affected))+(c.cvss?' · CVSS '+esc(c.cvss):'')+'</div></div>'+(c.kev?'<span class="b ex">Exploited</span>':'')+'</div>'}).join("")+'</div>':'')
  +'<h3>By product</h3><ul>'+p.groups.map(function(g){return '<li><b>'+esc(g.n)+'</b>: '+g.c.toLocaleString()+(g.c===1?' fix':' fixes')+(g.crit?', '+g.crit+' critical':'')+(g.ex?', '+g.ex+' already being used':'')+'</li>'}).join("")+'</ul><p class="srcs">Counted live from NVD, using CVEs reported by Microsoft on the release day and the day after, so totals can differ slightly from Microsoft’s own. Microsoft usually fixes its online services itself.</p></article>';
}
var BVS=[["day","Today"],["week","This week"],["patch","Patch Tuesday"]];
function briefSeg(v){return '<div class="bar2"><div class="seg">'+BVS.map(function(x){return '<button data-bv="'+x[0]+'" class="'+(v===x[0]?"on":"")+'">'+x[1]+'</button>'}).join("")+'</div></div>'}
// Quiz: questions you get wrong are kept on this device until you get them right.
function missGet(){try{var a=JSON.parse(localStorage.getItem("zb_miss")||"[]");return (Array.isArray(a)?a:[]).filter(function(q){return q&&typeof q.question==="string"&&Array.isArray(q.options)&&Number.isInteger(q.answer)&&q.options[q.answer]!==undefined})}catch(e){return []}}
function missSet(q,ok){var a=missGet().filter(function(x){return x.question!==q.question});if(!ok)a.unshift({question:q.question,options:q.options,answer:q.answer,explanation:q.explanation,tech:q.tech});try{localStorage.setItem("zb_miss",JSON.stringify(a.slice(0,100)))}catch(e){}}
function quizHtml(qs,A,mode){
 var done=Object.keys(A).length,n=qs.length,sc=qs.reduce(function(s,q,i){return s+(A[i]===q.answer?1:0)},0),m=mode==="miss"?qs.length:missGet().length;
 var h='<div class="bar2"><div class="seg"><button data-tv="day" class="'+(mode==="miss"?"":"on")+'">Today’s quiz</button><button data-tv="miss" class="'+(mode==="miss"?"on":"")+'">To retry ('+missGet().length+')</button></div></div>';
 if(mode==="miss"&&!n)return h+'<div class="empty">Nothing to retry. Questions you get wrong are kept here until you get them right.</div>';
 h+='<div class="note">'+done+' of '+n+' answered'+(done?' · score '+sc+'/'+done:'')+(mode==="miss"?'. Get a question right to take it off this list.':'')+'</div><div class="list">'+qs.map(function(q,i){var a=A[i],u=atkUrl(q.tech||"");return '<div class="card q"><div class="h">'+(i+1)+'. '+esc(q.question)+'</div>'+q.options.map(function(o,j){return '<button class="opt '+(a===undefined?"":j===q.answer?"ok":j===a?"bad":"")+'" data-q="'+i+'" data-o="'+j+'" '+(a===undefined?"":"disabled")+'>'+esc(o)+'</button>'}).join("")+(a===undefined?"":'<p class="cve-d" style="-webkit-line-clamp:unset;margin-top:10px"><b>'+(a===q.answer?"Correct.":"Not quite.")+'</b> '+esc(q.explanation)+(u?' <a href="'+u+'" target="_blank" rel="noopener noreferrer">Read more at MITRE</a>':'')+'</p>')+'</div>'}).join("")+'</div>';
 var wrong=done-sc;
 if(done===n)h+='<div class="card pad" style="margin-top:14px"><h2 style="margin:0 0 6px">You scored '+sc+' out of '+n+'</h2><div class="bar2" style="margin:0">'+(wrong&&mode!=="miss"?'<button class="btn" data-tv="miss">Retry the ones you missed</button>':'')+'<button class="btn '+(wrong&&mode!=="miss"?"g":"")+'" data-tv="'+(mode==="miss"?"miss":"again")+'">'+(mode==="miss"?(wrong?"Go again":"Done"):"Try the whole quiz again")+'</button></div></div>';
 return h;
}
// ---- "What should I do?" Fixed rules, no AI. Steps for a breach depend on the kinds of data exposed.
var GB="https://www.ncsc.gov.uk/guidance/data-breaches",GH="https://www.ncsc.gov.uk/guidance/recovering-a-hacked-account",GU="https://www.cisa.gov/secure-our-world/update-software";
var ACT=[
 [/\b(?:payment|credit|debit|bank or) cards?\b|card security code|\bcvv\b/i,"Call your bank on the number on your card and ask if it needs replacing. Check recent payments for any you don’t recognise."],
 [/\bbank\b|\biban\b|\bbrokerage\b/i,"Tell your bank its account details may have been exposed, and check recent payments."],
 [/prepaid|gift card/i,"Change the PIN on any prepaid or gift card, and use up or move the balance."],
 [/\bpasswords?\b(?! hints?)|login ids?\b/i,"Change your password there, and anywhere else you used the same one. Turn on two-step sign-in if it’s offered."],
 [/security questions?|password hints?/i,"Change your security questions and answers, here and anywhere else you used them."],
 [/auth(?:entication)? tokens?|session|api keys?/i,"Sign out of the account on all devices, then sign in again."],
 [/passport|driver|licen[cs]e|government|\bnational id|identity (?:number|document)|social security|\btax\b/i,"Ask whoever issued the ID whether you need a new one. Ask a credit reporting agency how to stop loans being taken out in your name."],
 [/health|medical|patient|appointment|chronic|diagnos|prescription/i,"Be careful with anyone who mentions your health details to pressure you or ask for money. Don’t pay, and report it to the police."],
 [/employee|staff|\bpay\b|payroll|salary/i,"If you work or used to work there, ask your employer what was exposed and what help is available."],
 [/private messages|letter contents/i,"Think about what you shared there. If anyone threatens to publish it, don’t pay, and report it to the police."]
];
function actSteps(kinds){
 var o=[];ACT.forEach(function(r,i){if(o.length>=3)return;if(kinds.some(function(k){return !/rewards|loyalty|membership/i.test(k)&&r[0].test(k)})&&!(i===1&&o[0]===ACT[0][1]))o.push(r[1])});
 if(!o.length)o.push("Look for a notice on the organisation’s website or app that says who is affected.");
 return o.concat("Watch for fake calls, texts and emails that mention this breach or use your real details. Don’t use their links. Go to the organisation’s own website instead.");
}
// b: {org, kinds, confirmed, hibp}
function actBreach(b){
 var pw=b.kinds.some(function(k){return ACT[3][0].test(k)});
 return '<details class="do"><summary>What should I do?</summary><p>If you’ve ever used or worked with '+esc(b.org)+':</p><ol>'+actSteps(b.kinds).map(function(s){return '<li>'+esc(s)+'</li>'}).join("")+'</ol>'
  +(b.confirmed?'':'<p class="do-n">This breach isn’t confirmed yet, so treat these steps as a precaution.</p>')
  +'<p class="do-n">'+(b.hibp?'<a href="https://haveibeenpwned.com/" target="_blank" rel="noopener noreferrer">Check if your email is in it</a> · ':'')+(pw?'<a href="'+GH+'" target="_blank" rel="noopener noreferrer">If someone got into your account</a> · ':'')+'<a href="'+GB+'" target="_blank" rel="noopener noreferrer">Official guidance (UK cyber security centre)</a></p></details>';
}
// One line on a CVE: how urgent it is and what to do. c: {kev, patch, severity, epss 0-1, affected}
function actLevel(c){
 var p=String(c.patch||""),fix=/\bavailable\b/i.test(p)&&!/\bno\b|not/i.test(p),none=/\bnone\b|\bno patch\b/i.test(p),hi=/^(?:critical|high)$/i.test(c.severity||"")||+c.epss>=0.1;
 if(c.kev)return fix?["now","Update now","Attackers are using this flaw, and a fix is available."]:none?["now","Act now","Attackers are using this flaw and there’s no fix yet. Turn the product off, or limit who can reach it, until there is one."]:["now","Act now","Attackers are using this flaw. Check the maker’s website for a fix today."];
 if(/^Microsoft/.test(c.affected||"")&&ptFam(c.affected)==="Azure and online services"&&!/</.test(String(c.affected).split(";")[0]))return ["calm","Probably nothing to install","Microsoft usually fixes its online services itself."];
 if(fix)return hi?["soon","Update soon","This flaw is serious or likely to be used, and a fix is available."]:["calm","Update when you can","A fix is available. Your next regular update is usually soon enough."];
 if(none)return hi?["soon","No fix yet","Limit who can reach the product, and install the fix as soon as it’s out."]:["calm","No fix yet","Keep an eye out for an update."];
 return hi?["soon","Check for a fix","This flaw is serious or likely to be used. The record doesn’t list a fix, so check the maker’s website."]:["calm","Check for a fix","The record doesn’t list a fix, so check the maker’s website when you can."];
}
function actCve(c){
 var a=actLevel(c),n=String(c.affected||"").split(";")[0].split(/ (?:<|>|=)/)[0].trim();if(!n||n.length>60||/^(?:not specified|unknown|n\/a)$/i.test(n))n="";
 return '<div class="act '+a[0]+'"><b>'+a[1]+(n?' if you use '+esc(n):'')+'.</b> '+a[2]+' <a href="'+GU+'" target="_blank" rel="noopener noreferrer">How to update</a></div>';
}
// Kinds of data on a breach card. "+2 more" shows the rest on the card, and never opens the card's link.
function kindChips(k){
 return k.length?'<div class="chips kinds" style="margin-top:8px">'+k.map(function(c,i){return '<span class="b ty"'+(i<8?'':' hidden')+'>'+esc(c)+'</span>'}).join("")+(k.length>8?'<button type="button" class="b more" data-more="'+(k.length-8)+'" aria-expanded="false">+'+(k.length-8)+' more</button>':'')+'</div>':'';
}
document.addEventListener("click",function(e){
 var t=e.target.closest&&e.target.closest("[data-more]");if(!t)return;e.preventDefault();e.stopPropagation();
 var open=t.getAttribute("aria-expanded")!=="true";t.setAttribute("aria-expanded",open);t.textContent=open?"Show fewer":"+"+t.dataset.more+" more";
 t.parentNode.querySelectorAll("span.b").forEach(function(s,i){if(i>=8)s.hidden=!open});
},true);
function triAns(t){return ls("triv_"+t.at,{})}
async function vTrivia(tk){
 var t=S.trivia||await api("/api/trivia");if(tk!==S.tk)return;S.trivia=t;
 var H=head("Trivia","Ten new cybersecurity and networking questions every day.");
 if(S.tv==="miss"){if(!S.mq){S.mq=missGet();S.ma={}}setView(H+quizHtml(S.mq,S.ma,"miss"));return}
 if(!t||!t.qs){setView(H+'<div class="empty">Today’s questions are generated daily at 00:00 UTC.</div>');return}
 setView(H+quizHtml(t.qs,triAns(t),"day"));
}
function kpi(l,v,s,c){return '<div class="card kpi st '+(c||"")+'"><div class="l">'+l+'</div><div class="v">'+v+'</div><div class="s">'+s+'</div></div>'}
function pct(a,b){return b?Math.round(a*100/b)+"%":"–"}
function hbars(rows,cls,ty){var m=Math.max.apply(null,rows.map(function(r){return r.c}).concat([1]));return rows.map(function(r){r={n:r.n.replace(/[;,:]+$/,""),c:r.c};return (ty?'<button type="button" class="hb hbk" data-ty="'+esc(r.n)+'" title="Show these CVEs">':'<div class="hb">')+'<span class="hl" title="'+esc(r.n)+'">'+esc(r.n)+'</span><span class="ht"><i class="'+(cls||"")+'" style="width:'+Math.max(1,r.c/m*100).toFixed(1)+'%"></i></span><span class="hv">'+r.c.toLocaleString()+'</span>'+(ty?'</button>':'</div>')}).join("")}
var SVN=["Critical","High","Medium","Low","Unknown"];
function lgd(names,cls){return '<div class="lg">'+names.map(function(n,i){return '<span><i class="'+cls[i]+'"></i>'+n+'</span>'}).join("")+'</div>'}
async function vTrends(tk){
 var H=head("Trends","How recent vulnerabilities break down, counted live from NVD and CISA KEV.");
 setView(H+loading(3));var t=await api("/api/trends");if(tk!==S.tk)return;
 if(t&&t.pending)setTimeout(function(){if(tk===S.tk)show()},8000);
 if(!t||!t.weeks||!t.weeks.length){setView(H+'<div class="note">Counting CVEs per week from NVD. NVD allows 5 requests every 30 seconds, so the first count takes about 2 minutes. It is kept on this device afterwards.</div>'+loading(3));return}
 var wk=t.weeks,tot=0,ch=0,mx=1;
 wk.forEach(function(w){var s=0;w.c.forEach(function(x){s+=x});w.s=s;tot+=s;ch+=w.c[0]+w.c[1];if(s>mx)mx=s});
 var full=wk.slice(0,-1),avg=0;full.forEach(function(w){avg+=w.s});avg=full.length?Math.round(avg/full.length):0;
 var pa=0,pt=0,ps=[[0,0,0],[0,0,0],[0,0,0],[0,0,0]];Object.keys(t.patch||{}).forEach(function(k){var p=k.split("|"),n=t.patch[k];pt+=n;if(p[1]==="0")pa+=n;if(+p[0]<4)ps[+p[0]][+p[1]]+=n});
 var h=H+'<div class="kpis">'+kpi("CVEs in "+(wk.length===1?"1 week":wk.length+" weeks"),tot.toLocaleString(),"published on NVD")+kpi("Average per week",full.length?avg.toLocaleString():"–","full weeks only")+kpi("Critical or high",pct(ch,tot),"of all CVEs","k-crit")+kpi("Patch or fix listed",pct(pa,pt),"last 48 hours","k-ok")+'</div>';
 h+='<div class="card pad" style="margin-bottom:14px"><h2>New CVEs per week, by severity</h2><div class="chart">'+wk.map(function(w,i){var last=i===wk.length-1,lab=new Date(w.w*1000).toLocaleDateString(undefined,{day:"numeric",month:"short",timeZone:"UTC"});
  return '<div class="wcol" title="Week of '+lab+(last?" (so far)":"")+": "+w.s.toLocaleString()+' CVEs&#10;'+SVN.map(function(n,j){return n+": "+w.c[j]}).join("&#10;")+'"><div class="wbar'+(last?" now":"")+'" style="height:'+(w.s/mx*100).toFixed(1)+'%">'+w.c.map(function(c,j){return c?'<i class="sg s'+j+'" style="flex:'+c+'"></i>':""}).join("")+'</div><span>'+(i%4===0?lab:"")+'</span></div>'}).join("")+'</div>'+lgd(SVN,["s0","s1","s2","s3","s4"])+'<p class="stat" style="margin:8px 0 0">The last bar is the current week so far. Hover or tap a bar for its breakdown.</p><p class="stat tip" style="margin:4px 0 0;color:var(--tx)"></p></div>';
 h+='<div class="g2"><div class="card pad"><h2 style="margin-bottom:8px">Most common incident types · last 48 hours</h2>'+hbars((t.types||[]).filter(function(r){return r.n!=="Other vulnerability"}).slice(0,8))+(function(){var o=(t.types||[]).filter(function(r){return r.n==="Other vulnerability"})[0];return o?'<p class="stat" style="margin:8px 0 0">'+o.c.toLocaleString()+' CVEs don’t fit a named type and aren’t shown.</p>':""})()+'</div><div class="card pad"><h2 style="margin-bottom:8px">Most affected vendors · last 48 hours</h2>'+hbars((t.vendors||[]).map(function(r){return {n:r.n.length<=3?r.n.toUpperCase():r.n,c:r.c}}).slice(0,10),"v")+'<p class="stat" style="margin:8px 0 0">Only CVEs that name an affected product.</p></div></div>';
 var km=1;(t.kev||[]).forEach(function(m){if(m.c>km)km=m.c});
 h+='<div class="g2"><div class="card pad"><h2>Added to CISA KEV per month</h2><div class="chart sm">'+(t.kev||[]).map(function(m){var lab=new Date(m.m+"-01T00:00:00Z").toLocaleDateString(undefined,{month:"short",timeZone:"UTC"});return '<div class="wcol" title="'+lab+": "+m.c+' added, '+(m.r||0)+' used in ransomware"><div class="wbar" style="height:'+(m.c/km*100).toFixed(1)+'%"><i class="sg s1" style="flex:'+(m.c-(m.r||0))+'"></i>'+(m.r?'<i class="sg s0" style="flex:'+m.r+'"></i>':"")+'</div><span>'+lab+'</span></div>'}).join("")+'</div>'+lgd(["Known exploited","Also used in ransomware"],["s1","s0"])+'<p class="stat tip" style="margin:6px 0 0;color:var(--tx)">Hover or tap a bar for its numbers.</p></div>';
 h+='<div class="card pad"><h2 style="margin-bottom:10px">Patch availability by severity · last 48 hours</h2>'+ps.map(function(r,i){var s=r[0]+r[1]+r[2];return '<div class="hb"><span class="hl">'+SVN[i]+'</span><span class="pb">'+(s?[["pa",r[0],"Patch available"],["pn",r[1],"No patch yet"],["pu",r[2],"Unknown"]].map(function(x){return x[1]?'<i class="'+x[0]+'" style="flex:'+x[1]+'" title="'+x[2]+": "+x[1].toLocaleString()+" ("+pct(x[1],s)+')"></i>':""}).join(""):"")+'</span><span class="hv">'+pct(r[0],s)+'</span></div>'}).join("")+lgd(["Patch available","No patch yet","Unknown"],["pa","pn","pu"])+'</div></div>';
 h+=(t.pending?'<div class="note">Still counting '+t.pending+' week'+(t.pending>1?'s':'')+' from NVD. The chart fills in as they arrive.</div>':'')+'<p class="srcs">Weekly counts from NVD by CVSS v3 severity (Unknown means no v3 score yet). Incident types, vendors and patch availability cover the '+(t.recent||0).toLocaleString()+' CVEs published in the last 48 hours. Exploited per month from CISA KEV. Updated '+esc(fmt(t.at))+'.</p>';
 setView(h);
}
function vLookup(){setView(head("Lookup","Look up any CVE, including ones older than 6 months.")+'<div class="bar2"><label class="search">'+ic("lookup")+'<input id="lq" placeholder="e.g. CVE-2024-3094"></label><button class="btn" id="lb">Look up</button></div><div id="lr"></div>')}
// detail drawer
async function openCve(c,id){
 if(!$("dr").classList.contains("o")){$("dr").classList.add("o");document.documentElement.classList.add("lock");history.pushState({dr:1},"")}
 $("drp").innerHTML=loading(3);
 try{if(!c)c=await api("/api/cve/"+id);else{try{var full=await api("/api/cve/"+c.id);if(full&&!full.error)c=Object.assign({},c,{description:(full.description||"").length>(c.description||"").length?full.description:c.description,refs:full.refs,kevInfo:full.kevInfo,atk:full.atk,packages:full.packages,source:full.source})}catch(e2){}}}catch(e){$("drp").innerHTML='<div class="err">'+esc(e.message)+'</div>';return}
 if(c.error){$("drp").innerHTML='<button class="ib" id="drx">Close</button><div class="err">'+esc(id+": "+c.error)+'</div>';return}
 var k=c.kevInfo;if(c.kev&&!k){try{var kr=await api("/api/kev?q="+enc(c.id));k=kr.rows.filter(function(x){return x.id===c.id})[0]}catch(e){}}
 if(!(c.id in S.epss)){try{var er=await api("/api/epss?ids="+c.id);S.epss[c.id]=er[c.id]||null}catch(e){}}
 var e=S.epss[c.id],prod=(c.affected||"").split(";")[0].split(" <")[0].trim();
 $("drp").innerHTML='<div class="cve-h" style="margin-bottom:10px"><span class="mono" style="font-size:16px">'+esc(c.id)+'</span>'+sevB(c)+(c.kev?'<span class="b ex">Exploited</span>':'')+epssHtml(e)+'<span class="grow"></span><button class="ib" id="drx">Close</button></div><h1 style="font-size:20px">'+esc(c.title)+'</h1>'+actCve({kev:!!(k||c.kev),patch:c.patch,severity:c.severity,epss:e&&e.e,affected:c.affected})+
 (k?'<div class="callout ex"><b>Actively exploited.</b> Added to CISA KEV on '+esc(fdate(k.added))+(k.ransom?'. Known use in ransomware campaigns':'')+'.<br>'+esc(k.action)+' Due '+esc(fdate(k.due))+'.</div>':'')+
 '<p>'+esc(c.description)+'</p>'+atkBox(c.atk)+'<div class="kv"><span>Affects</span><span>'+esc(c.affected)+'</span><span>Patch</span><span>'+esc(c.patch)+(c.patchInfo?' — '+(safeUrl(c.patchInfo)?'<a href="'+esc(c.patchInfo)+'" target="_blank" rel="noopener noreferrer">patch or advisory</a>':esc(c.patchInfo)):'')+'</span><span>Type</span><span>'+esc(c.type)+'</span><span>Published</span><span>'+esc(fmt(c.published))+'</span>'+(e?'<span>EPSS</span><span>'+(e.e*100).toFixed(2)+'% chance of exploitation in 30 days (higher than '+(e.p*100).toFixed(1)+'% of CVEs)</span>':'')+(c.vector?'<span>Vector</span><span class="mono" style="font-weight:400;word-break:break-all">'+esc(c.vector)+'</span>':'')+(c.cwe?'<span>Weakness</span><span>'+esc(c.cwe)+'</span>':'')+'</div>'+
 ((c.packages||[]).length?'<h2 style="margin:16px 0 6px">Affected packages (OSV)</h2><ul>'+c.packages.map(function(p){return '<li>'+esc(p.ecosystem)+': <span class="mono">'+esc(p.name)+'</span>'+(p.fixed.length?' · fixed in '+esc(p.fixed.join(", ")):'')+'</li>'}).join("")+'</ul>':'')+(c.source==='CVE.org'?'<div class="note">NVD hasn’t analysed this CVE yet, so these details come from the CVE.org record.</div>':'')+
 ((c.refs||[]).length?'<h2 style="margin:16px 0 6px">References</h2><ul>'+c.refs.map(function(u){return '<li style="word-break:break-all"><a href="'+esc(u)+'" target="_blank" rel="noopener noreferrer">'+esc(u)+'</a></li>'}).join("")+'</ul>':'')+
 '<div class="bar2" style="margin-top:18px"><a class="btn" href="https://nvd.nist.gov/vuln/detail/'+enc(c.id)+'" target="_blank" rel="noopener noreferrer">View on NVD</a>'+(prod&&prod!=="Not specified"&&W().indexOf(prod)<0?'<button class="btn g" data-ws="'+esc(prod)+'">Watch '+esc(prod.length>30?prod.slice(0,30)+"…":prod)+'</button>':'')+'</div>';
}
// Back closes an open CVE instead of leaving the page.
function hideDr(){$("dr").classList.remove("o");document.documentElement.classList.remove("lock")}
function closeDr(){if(!$("dr").classList.contains("o"))return;hideDr();if(history.state&&history.state.dr)history.back()}
window.addEventListener("popstate",function(){if($("dr").classList.contains("o"))hideDr()});
// status line
function status(){var w=DS.waiting;$("st").textContent=(navigator.onLine===false?"Offline · showing saved data":"Live data from NVD, CISA KEV, FIRST EPSS and OSV")+(w?" · waiting for NVD ("+w+" queued)":"")}
// routing
// ---- watchlist helper: suggestions while typing, and a check of what a name really matches before it is added.
// Entries are "Label|what is searched for (if different)|other names people type". Each was checked against real CVE records, and
// services that rarely get CVEs are left out on purpose. wltest.mjs repeats that check.
var WLS=("iPhone and iPad|Apple iOS|ipados,iphone,ipad;Mac|Apple macOS|macbook,imac,osx;Apple Watch|Apple watchOS;Apple TV|Apple tvOS;Safari|Apple Safari|browser;Apple, everything|Apple;"
+"Android|Google Android|phone;Samsung phones|Samsung Mobile|galaxy;Huawei||phone;Google Chrome||browser;Microsoft Edge||browser;Firefox|Mozilla Firefox|browser;Thunderbird|Mozilla Thunderbird|email,mail;"
+"Windows|Microsoft Windows|pc,laptop;Microsoft 365 and Office|Microsoft 365|office,word,excel,powerpoint,onenote;Outlook|Microsoft Outlook|email,mail,hotmail;Microsoft Teams;SharePoint|Microsoft SharePoint;Microsoft Exchange||email,mail;Microsoft Azure||cloud;SQL Server|Microsoft SQL Server|mssql,database;Visual Studio Code||vscode;Microsoft, everything|Microsoft;"
+"WhatsApp|Facebook WhatsApp|meta;Zoom|Zoom Communications|video calls;TeamViewer;Adobe Acrobat and Reader|Adobe Acrobat|pdf;Foxit PDF|Foxit|pdf;Photoshop|Adobe Photoshop;Adobe, everything|Adobe;WinRAR|RARLAB|zip,rar;VLC media player|VideoLAN;Notepad++;Java|Oracle Java;"
+"Bitwarden||password;KeePass||password;OpenVPN||vpn;Avast and Norton|Avast|antivirus,avg;Trend Micro||antivirus;Acronis||backup;"
+"TP-Link||router,wifi,tapo,kasa;Netgear||router,wifi;ASUS routers|ASUS Router|wifi;D-Link|D-Link Corporation|router,wifi;Linksys||router,wifi;Tenda||router,wifi;Zyxel||router,wifi;Ubiquiti UniFi|Ubiquiti|router,wifi;MikroTik||router;Synology||nas,storage;QNAP||nas,storage;Hikvision||camera,cctv;Philips Hue||lights,smart home;Home Assistant||smart home;Plex Media Server;HP computers and printers|HP Inc|printer,laptop;Dell||laptop,server;NVIDIA||graphics,gpu;"
+"Fortinet FortiOS||fortigate,firewall,vpn;Fortinet, everything|Fortinet;Cisco||router,firewall;Palo Alto Networks||firewall,vpn,globalprotect,pan-os;SonicWall||firewall,vpn;Ivanti||vpn;Citrix NetScaler||vpn;Citrix, everything|Citrix;F5 BIG-IP;Juniper|Juniper Networks|router,firewall;VMware||broadcom,esxi;Veeam||backup;Splunk;Okta||sign-in;ServiceNow;PaperCut||printer;"
+"Linux kernel;Ubuntu|Canonical Ubuntu;Red Hat Linux|Red Hat Enterprise Linux|rhel;WordPress||website,blog;WooCommerce||shop,website;Elementor||website;Drupal||website;Joomla||website;Magento|Adobe Commerce|shop;Apache web server|Apache HTTP Server|website,httpd;Apache Tomcat;nginx|F5 NGINX|website;Node.js|nodejs|javascript;Next.js|vercel next.js|javascript,nextjs;Python|CPython;Docker|Docker Desktop|containers;Kubernetes||k8s,containers;GitHub Enterprise|GitHub Enterprise Server;GitLab;Jenkins;Jira|Jira Software|atlassian;Confluence|Confluence Data Center|atlassian;MySQL|Oracle MySQL|database;PostgreSQL||postgres,database;MongoDB||database;Oracle, everything|Oracle|database;SAP;Moodle;Nextcloud||cloud,storage;Roundcube||email,mail;Grafana;n8n||automation;Claude Code|Anthropic Claude|ai").split(";").map(function(x){var p=x.split("|"),t=p[1]||p[0];return {l:p[0],t:t,w:wNorm(p[0]+" "+t).split(" "),a:p[2]?p[2].split(","):[]}});
var WQ="",WP=null,WSI=-1,WPK=0;
function wNorm(s){return String(s).toLowerCase().replace(/[^a-z0-9+]+/g," ").trim()}
function wSuggest(v){
 var q=wNorm(v),o=[];if(!q)return o;
 WLS.forEach(function(x,i){var l=wNorm(x.l),s=l.indexOf(q)===0?0:(" "+l+" "+wNorm(x.t)).indexOf(" "+q)>=0?1:x.a.some(function(a){return wNorm(a).indexOf(q)===0})?2:-1;if(s>=0)o.push([s,i,x])});
 return o.sort(function(a,b){return a[0]-b[0]||a[1]-b[1]}).slice(0,6).map(function(x){return x[2]});
}
// How many single-letter changes turn one word into the other (short words only).
function wDist(a,b){
 if(Math.abs(a.length-b.length)>2)return 9;
 var p=[],i,j;for(j=0;j<=b.length;j++)p[j]=j;
 for(i=1;i<=a.length;i++){var d=p[0];p[0]=i;for(j=1;j<=b.length;j++){var t=p[j];p[j]=Math.min(p[j]+1,p[j-1]+1,d+(a[i-1]===b[j-1]?0:1));d=t}}
 return p[b.length];
}
function wListed(t){var q=wNorm(t);return WLS.filter(function(x){return wNorm(x.t)===q})[0]||null}
function wNear(v){
 var q=wNorm(v).slice(0,40),hit;if(!q||wListed(v))return [];
 hit=WLS.filter(function(x){return wNorm(x.l)===q||x.a.indexOf(q)>=0||x.w.indexOf(q)>=0});
 if(!hit.length&&q.length>3){var best=q.length>6?2:1,m=[];WLS.forEach(function(x){var d=Math.min.apply(null,x.w.concat([wNorm(x.l)]).map(function(y){return y.length>3?wDist(q,y):9}));if(d<best+1)m.push([d,x])});m.sort(function(a,b){return a[0]-b[0]});hit=m.filter(function(y){return y[0]===m[0][0]}).map(function(y){return y[1]})}
 return hit.sort(function(a,b){return (/everything/.test(b.l)?1:0)-(/everything/.test(a.l)?1:0)}).slice(0,3);
}
function wProd(c){var p=String(c.affected||"").split(/[;,]/)[0].split(/ (?:[<>]|v?\d|before|prior|through|versions?\b)/)[0].trim();return /^(?:not specified|unknown|n\/a)?$/i.test(p)?"":p.length>50?p.slice(0,49)+"…":p}
function wJudge(term,rows){
 var ws=term.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean),n={},top=[],named=0;
 rows.forEach(function(c){var s=" "+(String(c.title||"")+" "+String(c.affected||"")).toLowerCase().replace(/[^a-z0-9]+/g," ")+" ";if(ws.every(function(w){return s.indexOf(" "+w+" ")>=0}))named++;var p=wProd(c);if(p)n["$"+p]=(n["$"+p]||0)+1});
 top=Object.keys(n).sort(function(a,b){return n[b]-n[a]});
 return {top:top.slice(0,3).map(function(k){return k.slice(1)}),most:top.length?n[top[0]]/rows.length:0,passing:rows.length>0&&named/rows.length<0.5};
}
function wpHtml(){
 var p=WP;if(!p)return "";
 var q='<b>'+esc(p.t)+'</b>',near=p.near&&p.near.length?'<div class="chips wn"><span class="wq">Did you mean:</span>'+p.near.map(function(x){return '<button type="button" class="chip" data-wsg="'+esc(x.t)+'">'+esc(x.l)+'</button>'}).join("")+'</div>':"",h;
 if(p.s==="msg")return '<div class="wpv warn"><p>'+esc(p.m)+'</p></div>';
 if(p.s==="load")return '<div class="wpv"><p>Checking what '+q+' matches…</p><p class="wq">NVD allows 5 searches every 30 seconds, so this can take up to a minute. You can add it without waiting.</p><div class="wpb"><button type="button" class="btn g" data-wadd="1">Add without checking</button><button type="button" class="btn g" data-wcan="1">Cancel</button></div></div>';
 if(p.s==="err")h='<p>Couldn’t check '+q+' right now. You can still add it.</p>';
 else if(!p.n)h=p.b.length?'<p>No CVE from the last 6 months fits '+q+', but its data breaches will show here.</p>':'<p><b>No matches.</b> No CVE from the last 6 months, or breach from the past year, fits '+q+'. Check the spelling. Some online services fix their own flaws and rarely get CVEs.</p>';
 else{
  h='<p>'+(p.l&&p.l!==p.t?esc(p.l)+' is searched as '+q+'. It':q)+' matches <b>'+p.n.toLocaleString()+(p.cap?"+":"")+'</b> CVE'+(p.n===1&&!p.cap?"":"s")+' from the last 6 months.'+(p.j.top.length?' The latest '+(p.j.most>=0.5?'are mostly <b>'+esc(p.j.top[0])+'</b>.':'include '+p.j.top.map(esc).join(", ")+'.'):"")+'</p><p class="wq">Newest: '+esc(String(p.first||"").slice(0,140))+'</p>';
  if(p.j.passing&&!p.l)h+='<p><b>Check this one.</b> Most of the latest matches aren’t for a product called '+q+', so they may be about something else. Try adding the maker’s name.</p>';
 }
 var odd=p.s==="ok"&&(!p.n?!p.b.length:p.j.passing&&!p.l);
 if(p.s==="ok"&&p.b.length)h+='<p>'+(p.b.length===1?"Breach":"Breaches")+' from the past year: '+p.b.slice(0,3).map(function(x){return '<b>'+esc(x.t)+'</b> ('+esc(wDate(x.d))+')'}).join(", ")+(p.b.length>3?' and '+(p.b.length-3)+' more':'')+'.</p>';
 return '<div class="wpv'+(odd?" warn":"")+'">'+h+near+'<div class="wpb">'+'<button type="button" class="btn" data-wadd="1">'+(p.s==="ok"&&!odd?"Add":"Add anyway")+'</button><button type="button" class="btn g" data-wcan="1">Cancel</button></div></div>';
}
function wpDraw(){var e=$("wp");if(e)e.innerHTML=wpHtml()}
function wsDraw(){
 var e=$("wsl"),i=$("wi");if(!e||!i)return;var a=document.activeElement===i?wSuggest(WQ):[];if(WSI>=a.length)WSI=-1;
 e.hidden=!a.length;i.setAttribute("aria-expanded",a.length?"true":"false");if(WSI>=0)i.setAttribute("aria-activedescendant","wso"+WSI);else i.removeAttribute("aria-activedescendant");
 e.innerHTML=a.map(function(x,k){return '<li role="option" id="wso'+k+'" aria-selected="'+(k===WSI)+'" class="'+(k===WSI?"on":"")+'" data-wsg="'+esc(x.t)+'"><span>'+esc(x.l)+'</span>'+(x.l!==x.t?'<small>searches for '+esc(x.t)+'</small>':"")+'</li>'}).join("");
}
function wsHide(){var e=$("wsl"),i=$("wi");WSI=-1;if(e)e.hidden=true;if(i){i.setAttribute("aria-expanded","false");i.removeAttribute("aria-activedescendant")}}
function wGo(v){
 var t=String(v||"").replace(/\|/g," ").trim().replace(/\s+/g," ").slice(0,40),k=++WPK,has=wHave(),l;wsHide();
 if(t.length<2){WP={s:"msg",m:"Type at least 2 letters of a product or service."};wpDraw();return}
 if(has.some(function(x){return x.toLowerCase()===t.toLowerCase()})){WP={s:"msg",m:"You’re already watching “"+t+"”."};wpDraw();return}
 if(has.length>=15){WP={s:"msg",m:"The watchlist holds up to 15 names. Remove one to add another."};wpDraw();return}
 l=wListed(t);WP={s:"load",t:t,l:l?l.l:""};wpDraw();
 wFetch(t).then(function(r){if(k!==WPK)return;var rows=(r.rows||[]).slice(0,25);WP={s:"ok",t:t,l:l?l.l:"",n:r.total||0,cap:!!r.capped,first:rows[0]&&rows[0].title,j:wJudge(t,rows),b:r.br||[],near:wNear(t)};wpDraw()},function(){if(k!==WPK)return;WP={s:"err",t:t,near:wNear(t)};wpDraw()});
}
function wBox(place){return '<div class="bar2 wbx"><label class="search">'+ic("watch")+'<input id="wi" maxlength="40" autocomplete="off" autocapitalize="off" spellcheck="false" role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="wsl" aria-label="Product or service to watch" placeholder="'+place+'" value="'+esc(WQ)+'"></label><button class="btn" id="wa">Check</button><ul id="wsl" class="wsl" role="listbox" aria-label="Suggestions" hidden></ul></div><div id="wp" aria-live="polite">'+wpHtml()+'</div>'}
document.addEventListener("input",function(e){if(e.target.id!=="wi")return;WQ=e.target.value;WSI=-1;WPK++;if(WP){WP=null;wpDraw()}wsDraw()});
document.addEventListener("focusin",function(e){if(e.target.id==="wi"&&!WP)wsDraw()});
document.addEventListener("keydown",function(e){
 if(e.target.id!=="wi")return;var n=($("wsl")&&!$("wsl").hidden)?$("wsl").children.length:0;
 if((e.key==="ArrowDown"||e.key==="ArrowUp")&&n){e.preventDefault();WSI=(WSI+(e.key==="ArrowDown"?1:n+(WSI<0?1:0)-1))%n;wsDraw()}
 else if(e.key==="Escape"&&n)wsHide();
 else if(e.key==="Enter"){var o=WSI>=0&&n?$("wsl").children[WSI].getAttribute("data-wsg"):"";if(o){WQ=o;e.target.value=o}wGo(e.target.value)}
});
document.addEventListener("click",function(e){
 var c=e.target.closest?e.target:document.body,t=c.closest("[data-wsg],[data-wadd],[data-wcan],#wa");
 if(!t){if(!c.closest(".wbx"))wsHide();return}
 if(t.id==="wa"){wGo($("wi").value);return}
 if(t.hasAttribute("data-wsg")){WQ=t.getAttribute("data-wsg");if($("wi"))$("wi").value=WQ;wGo(WQ);return}
 var p=WP;WP=null;WPK++;if(t.hasAttribute("data-wadd")&&p&&p.t){WQ="";wAdd(p.t)}else wpDraw();
 if($("wi")){$("wi").focus({preventScroll:true});wsHide()}
});
// Breaches at the companies being watched: a short list that opens the full entry in the Breaches tab. x = {t name, d date, c kinds of data, n count, nt count in words}
function wbHtml(a){
 if(!a.length)return "";
 return '<div class="card wbr"><div class="ch"><h2>Breaches at names you watch</h2></div>'+a.slice(0,5).map(function(x){return '<button type="button" class="wbi" data-wbq="'+esc(x.t)+'"><span class="wbt">'+esc(x.t)+'</span>'+rateB(brRate(x.c,x.n))+'<span class="wq">'+esc(wDate(x.d))+(x.n||x.nt?' · '+(x.nt?esc(x.nt):x.n.toLocaleString()+' accounts'):'')+'</span></button>'}).join("")+(a.length>5?'<p class="wq wbm">And '+(a.length-5)+' more. Search the Breaches tab to see them.</p>':'')+'</div>';
}
document.addEventListener("click",function(e){var t=e.target.closest&&e.target.closest("[data-wbq]");if(t){e.preventDefault();e.stopPropagation();wbGo(t.getAttribute("data-wbq"))}},true);
function wDate(d){return fdate(d)}
function wbGo(t){S.bq=t;S.hi=false;S.bpage=1;go("breaches")}
function wHave(){return W()}
function wAdd(t){addWatch(t);show()}
function wFetch(t){return api("/api/watch?t="+enc(t))}
var VIEWS={overview:vOverview,trends:vTrends,breaches:vBreaches,cves:vCves,new:vNew,exploited:vExploited,watch:vWatch,news:function(tk){return vNews(tk,false)},brief:vBrief,trivia:vTrivia,flag:function(tk){return vNews(tk,true)},lookup:vLookup,packages:vPackages};
async function show(){var tk=++S.tk;nav();try{await VIEWS[S.tab](tk)}catch(e){if(tk===S.tk)setView('<div class="err">Couldn’t load this view: '+esc(e.message)+'</div>')}}
function isTab(t){return Object.prototype.hasOwnProperty.call(VIEWS,t)}
function go(t){if(!isTab(t))t="overview";S.tab=t;S.tv="day";S.mq=null;if($("dr").classList.contains("o"))hideDr();if(location.hash!=="#"+t)history[isTab(location.hash.slice(1))?"pushState":"replaceState"](null,"","#"+t);setView("");window.scrollTo(0,0);show()}
window.addEventListener("hashchange",function(){var t=location.hash.slice(1);if(isTab(t)&&t!==S.tab)go(t)});
function addWatch(v){v=(v||"").trim().slice(0,40);if(v.length<2)return;var a=W();if(a.map(function(x){return x.toLowerCase()}).indexOf(v.toLowerCase())<0&&a.length<15){a.push(v);setW(a)}S.wpage=1}
document.addEventListener("click",function(ev){
 var t=ev.target.closest("[data-t],[data-go],[data-s],[data-so],[data-p],[data-kevt],[data-f],[data-q],[data-xv],[data-kp],[data-rans],[data-wp],[data-bp],[data-wr],[data-ws],[data-bv],[data-by],[data-tv],[data-pc],[data-cve],[data-u],[data-i],#lb,#drx,#drc,#rf");
 if(!t||(ev.target.closest(".do")&&!t.closest(".do")))return;var d=t.dataset;
 if(t.tagName==="A"&&!d.xv)return;
 if(d.f!==undefined){ev.stopPropagation();var fl=flags(),k=d.f,ix=-1;fl.forEach(function(x,n){if(nkey(x)===k)ix=n});if(ix>=0)fl.splice(ix,1);else{var n=(S.news||[]).filter(function(x){return nkey(x)===k})[0];if(n)fl.unshift(n)}saveFlags(fl);show();return}
 if(d.ws!==undefined){addWatch(d.ws);if(S.tab==="watch")show();else{t.outerHTML='<span class="b w">Watching</span>';nav()}return}
 if(d.wr!==undefined){var a=W();a.splice(+d.wr,1);setW(a);S.wpage=1;show();return}
 if(d.t){go(d.t);return}
 if(d.bv){S.bview=d.bv;show();return}
 if(d.by){S.by=d.by;show();return}
 if(d.pc){openCve(null,d.pc);return}
 if(d.tv){if(d.tv==="again"){lsSet("triv_"+S.trivia.at,{});S.tv="day"}else{S.tv=d.tv;S.mq=null}window.scrollTo(0,0);show();return}
 if(d.go==="crit"){S.sev="Critical";S.sort="recent";S.page=1;S.q="";go("cves");return}
 if(d.xv){ev.preventDefault();S.xv=d.xv;if(S.tab!=="exploited")go("exploited");else{setView("");show()}return}
 if(d.so){S.sort=d.so;S.page=1;show();return}
 if(d.s!==undefined){S.sev=d.s;S.page=1;show();return}
 if(d.kevt){S.kev=!S.kev;S.page=1;show();return}
 if(d.rans){S.ransom=!S.ransom;S.kpage=1;setView("");show();return}
 if(d.p){S.page=+d.p;window.scrollTo(0,0);show();return}
 if(d.kp){S.kpage=+d.kp;window.scrollTo(0,0);show();return}
 if(d.wp){S.wpage=+d.wp;window.scrollTo(0,0);show();return}
 if(d.bp){S.bpage=+d.bp;window.scrollTo(0,0);show();return}
 if(d.q!==undefined){var ms=S.tv==="miss",tq=S.trivia,A=ms?S.ma:triAns(tq),qq=(ms?S.mq:tq.qs)[+d.q];if(A[d.q]===undefined&&qq){A[d.q]=+d.o;missSet(qq,+d.o===qq.answer);if(!ms)lsSet("triv_"+tq.at,A)}show();return}
 if(t.id==="lb"){lookupGo();return}
 if(t.id==="drx"||t.id==="drc"){closeDr();return}
 if(t.id==="rf"){if(S.cool)return;S.cool=1;t.disabled=true;var n=30;t.textContent="Refresh (30s)";var iv=setInterval(function(){n--;if(n<=0){clearInterval(iv);S.cool=0;t.disabled=false;t.textContent="Refresh"}else t.textContent="Refresh ("+n+"s)"},1000);S.trivia=null;setView("");refresh().then(show);status();return}
 if(d.i!==undefined){openCve(S.rows[+d.i]);return}
 if(d.cve){openCve(null,d.cve);return}
 if(d.u){window.open(d.u,"_blank","noopener,noreferrer");return}
});
document.addEventListener("click",function(e){var c=e.target.closest(".wcol");if(!c)return;var p=c.closest(".card").querySelector(".tip");if(p)p.textContent=(c.getAttribute("title")||"").split("\n").join(" · ");document.querySelectorAll(".wcol.sel").forEach(function(x){x.classList.remove("sel")});c.classList.add("sel")});
function cnum(n){n=+n||0;return n>=1e9?(n/1e9).toFixed(1)+"B":n>=1e6?(n/1e6).toFixed(1)+"M":n>=1e4?Math.round(n/1e3)+"K":n.toLocaleString()}
var BY={company:"Stated by the organisation",regulator:"From an official source",press:"Reported by the press",attackers:"Claimed by the attackers, not confirmed",filing:"From the company’s official filing"};
var CB='<span class="b ok">Confirmed</span>',RB='<span class="b s-High">Reported</span>',WHY={company:"Confirmed by the organisation",regulator:"Confirmed by an official source",outlets:"Confirmed by independent news outlets"};
function brLinks(b){var l=(b.kind==="rep"?[]:[{t:"Have I Been Pwned",u:"https://haveibeenpwned.com/Breach/"+enc(b.name)}]).concat(b.links||[]).filter(function(x){return safeUrl(x.u)});return l.length?'<p class="srcs" style="margin:10px 0 0">'+(b.kind==="rep"&&l.length===1?'One source so far: ':'Sources: ')+l.map(function(x){return '<a href="'+esc(safeUrl(x.u))+'" target="_blank" rel="noopener noreferrer">'+esc(x.t)+'</a>'}).join(" · ")+'</p>':''}
function brCard(b){
 var cls=(b.classes||"").split("|").filter(function(x){return x}),rep=b.kind==="rep",rt=b.fab?["",""]:brRate(cls,b.cnt),sev={High:"Critical",Medium:"Medium",Low:"Low"}[rt[0]]||"Unknown";
 return '<div class="card cve" style="cursor:default" data-sev="'+sev+'"><div class="cve-h">'+(b.fab?"":rateB(rt))+(rep?(b.conf?CB:RB):'<span class="b w">In Have I Been Pwned</span>'+(b.kind==="both"?(b.conf?CB:RB):''))+(b.domain?'<span class="b src">'+esc(b.domain)+'</span>':'')+(rep||b.verified?'':'<span class="b">Unverified</span>')+(b.fab?'<span class="b">Likely fabricated</span>':'')+(b.spam?'<span class="b">Spam list</span>':'')+'<time>'+(rep?"Reported ":"Added ")+esc(fdate(b.when))+'</time></div><div class="cve-t">'+esc(b.title)+'</div><div class="cve-a"><span>Affected</span>'+(rep?esc(b.nt||"Number not given"):(b.cnt||0).toLocaleString()+' accounts · breached '+esc(fdate(b.bdate)))+'</div>'+(rep?'<div class="x" style="font-size:12.5px;color:var(--mu)">'+(WHY[b.conf]||(BY[b.by]||BY.press)+(b.by==="attackers"?"":". Not yet confirmed"))+'</div>':'')+kindChips(cls)+'<p class="cve-d" style="-webkit-line-clamp:5">'+esc(b.descr)+'</p>'+brLinks(b)+actBreach({org:b.title,kinds:cls,confirmed:!!b.conf||(!rep&&!!b.verified&&!b.fab),hibp:!rep})+'</div>';
}
async function vBreaches(tk){
 var top=head("Data breaches","Breaches recently added to Have I Been Pwned, newest first. Updated daily.");
 if(!$("bl"))setView(top+''+brNote()+'<div id="bk"></div><div class="bar2"><label class="search">'+ic("lookup")+'<input id="bq" placeholder="Search by company, website or data type, e.g. passwords" value="'+esc(S.bq||"")+'"></label><span id="bhi"></span></div><div id="bl"></div>');
 $("bhi").innerHTML=hiB(S.hi);
 $("bl").innerHTML=loading(4);
 var r=await api("/api/breaches?q="+enc(S.bq||"")+(S.hi?"&imp=high":"")+"&page="+(S.bpage||1));if(tk!==S.tk)return;
 var l=r.last30||{};
 $("bk").innerHTML='<div class="kpis">'+kpi("Added in last 30 days",(l.n||0).toLocaleString(),"new breaches")+kpi("Accounts exposed",cnum(l.a),"in those breaches","k-crit")+kpi("Largest breach",cnum(l.m),"accounts, last 30 days","k-kev")+kpi("Tracked",(r.all||r.total||0).toLocaleString(),"breaches added in the last year")+'</div>';
 $("bl").innerHTML=r.rows.length?'<div class="list">'+r.rows.map(brCard).join("")+'</div>'+pager(S.bpage||1,r.total,false,"bp"):'<div class="empty">'+(S.bq||S.hi?"No breaches match.":"No breaches loaded right now.")+'</div>';
}
function lookupGo(){var id=($("lq").value||"").trim().toUpperCase();if(!/^CVE-\d{4}-\d{4,}$/.test(id)){$("lr").innerHTML='<div class="err">Enter an ID like CVE-2024-3094.</div>';return}openCve(null,id)}
var deb;
document.addEventListener("input",function(e){var id=e.target.id,v=e.target.value;clearTimeout(deb);
 if(id==="q")deb=setTimeout(function(){S.q=v;S.page=1;show()},350);
 else if(id==="nq")deb=setTimeout(function(){S.nq=v;show().then(function(){var el=$("nq");if(el){el.focus();el.setSelectionRange(v.length,v.length)}})},350);
 else if(id==="kq")deb=setTimeout(function(){S.kq=v;S.kpage=1;show()},350);
 else if(id==="bq")deb=setTimeout(function(){S.bq=v;S.bpage=1;show()},350)});
document.addEventListener("change",function(e){if(e.target.id==="src"){S.src=e.target.value;show()}});
document.addEventListener("keydown",function(e){if(e.key==="Escape")closeDr();if(e.key!=="Enter")return;var id=e.target.id;
 if(id==="lq")lookupGo();
 if(id==="pj"){S.page=Math.max(1,parseInt(e.target.value)||1);window.scrollTo(0,0);show()}});
glStart(["view","drp"]);go(location.hash.slice(1)||"overview");status();onStatus(status);window.addEventListener("online",status);window.addEventListener("offline",status);
// Phone menu: the "All tabs" list, faded edges, and the mouse wheel moving the strip sideways.
(function(){
 var n=$("nav"),b=$("allt"),m=$("allm");
 function edge(){var x=n.scrollLeft,e=n.scrollWidth-n.clientWidth;n.classList.toggle("fl",e>4&&x>4);n.classList.toggle("fr",e>4&&x<e-4)}
 function show(o){
  if(o)m.innerHTML=[].map.call(n.querySelectorAll(".nav"),function(t){var on=t.classList.contains("on");return '<button type="button" class="mtab'+(on?' on" aria-current="page':'')+'" data-t="'+t.getAttribute("data-t")+'">'+t.innerHTML+'</button>'}).join("");
  m.hidden=!o;b.setAttribute("aria-expanded",String(o))}
 b.addEventListener("click",function(){show(m.hidden)});
 document.addEventListener("click",function(e){if(!m.hidden&&!b.contains(e.target)&&(!m.contains(e.target)||e.target.closest(".mtab")))show(false)});
 document.addEventListener("keydown",function(e){if(e.key==="Escape"&&!m.hidden){show(false);b.focus()}});
 window.addEventListener("popstate",function(){show(false)});
 window.addEventListener("resize",edge);
 n.addEventListener("scroll",edge,{passive:true});
 n.addEventListener("wheel",function(e){
  var d=e.deltaY*(e.deltaMode===1?16:1),x=n.scrollLeft;
  if(e.ctrlKey||e.shiftKey||Math.abs(e.deltaX)>=Math.abs(e.deltaY)||n.scrollWidth<=n.clientWidth)return;
  n.scrollLeft+=d;if(n.scrollLeft!==x)e.preventDefault()},{passive:false});
 new MutationObserver(edge).observe(n,{childList:true});edge();
})();

// ---- Packages tab: open-source package advisories from OSV
function vPackages(tk){
 var eco=S.peco||"npm";
 setView(head("Packages","Check an open-source package for known vulnerabilities (OSV.dev covers npm, PyPI, Maven, Go, NuGet and more).")+'<div class="card pad" style="margin-bottom:14px"><div class="bar2" style="margin-bottom:0"><select id="pe" class="ib" style="padding:8px 10px">'+ECOSYSTEMS.map(function(x){return '<option'+(x===eco?" selected":"")+'>'+esc(x)+'</option>'}).join("")+'</select><label class="search">'+ic("packages")+'<input id="pn" placeholder="Package name, e.g. lodash" value="'+esc(S.pname||"")+'"></label><label class="search" style="flex:0 1 160px;min-width:120px"><input id="pv" placeholder="Version (optional)" value="'+esc(S.pver||"")+'"></label><button class="btn" id="pb">Check</button></div></div><div id="pr"></div>');
 if(S.pname)pkgGo(tk);
}
async function pkgGo(tk){
 var el=$("pr");if(!el)return;el.innerHTML=loading(3);
 try{
  var r=await api("/api/packages?eco="+enc(S.peco||"npm")+"&name="+enc(S.pname)+"&version="+enc(S.pver||""));if(tk!==S.tk||!$("pr"))return;
  $("pr").innerHTML=(r.rows.length?'<div class="note">'+r.total+' known '+(r.total===1?"vulnerability":"vulnerabilities")+' for '+esc(S.pname)+(S.pver?" "+esc(S.pver):"")+', newest first.</div><div class="list">'+r.rows.map(function(v){return '<div class="card cve" data-sev="'+esc(v.severity)+'" data-u="'+esc(v.url)+'"><div class="cve-h"><span class="mono">'+esc(v.id)+'</span><span class="b s-'+esc(v.severity)+'">'+esc(v.severity)+'</span>'+(v.cve?'<button class="chip" data-cve="'+esc(v.cve)+'">'+esc(v.cve)+'</button>':'')+(v.fixed.length?'<span class="b ok">Fixed in '+esc(v.fixed.join(", "))+'</span>':'<span class="b no">No fix listed</span>')+'<time>'+esc(fdate((v.published||"").slice(0,10)))+'</time></div><div class="cve-t">'+esc(v.summary||v.id)+'</div>'+(v.details&&v.details!==v.summary?'<p class="cve-d">'+esc(v.details)+'</p>':'')+'</div>'}).join("")+'</div>':'<div class="empty">No known vulnerabilities for '+esc(S.pname)+(S.pver?" "+esc(S.pver):"")+' in '+esc(S.peco||"npm")+'. Check the spelling: names are exact.</div>');
 }catch(e){if($("pr"))$("pr").innerHTML='<div class="err">Couldn’t check this package: '+esc(e.message)+'</div>'}
}
function pkgSubmit(){S.peco=$("pe").value;S.pname=($("pn").value||"").trim();S.pver=($("pv").value||"").trim();if(!S.pname){$("pr").innerHTML='<div class="err">Enter a package name.</div>';return}pkgGo(S.tk)}
document.addEventListener("click",function(e){if(e.target.id==="pb")pkgSubmit()});
document.addEventListener("keydown",function(e){if(e.key==="Enter"&&(e.target.id==="pn"||e.target.id==="pv"))pkgSubmit()});

// ---- install as an app, and work offline
var deferredInstall=null;
window.addEventListener("beforeinstallprompt",function(e){e.preventDefault();deferredInstall=e;$("inst").hidden=false});
window.addEventListener("appinstalled",function(){deferredInstall=null;$("inst").hidden=true});
$("inst").addEventListener("click",function(){if(!deferredInstall)return;deferredInstall.prompt();deferredInstall.userChoice.finally(function(){deferredInstall=null;$("inst").hidden=true})});
if("serviceWorker" in navigator&&location.protocol==="https:")navigator.serviceWorker.register("sw.js").catch(function(){});
