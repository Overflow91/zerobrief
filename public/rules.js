// Fixed rules shared by the data layer and the page. No AI, no network, no page access.
var ORGX=/^(?:the|inc|ltd|llc|plc|corp|corporation|co|company|limited|holdings?|group|international|global|of|and)$/;
function orgToks(s){return (String(s).normalize("NFKD").replace(/[\u0300-\u036f]/g,"").toLowerCase().match(/[a-z0-9]+/g)||[]).filter(function(w){return !ORGX.test(w)})}
// The same organisation: one name's words all appear in the other's, starting with the same word.
export function sameOrg(a,b){var x=orgToks(a),y=orgToks(b);if(!x.length||!y.length||x[0]!==y[0])return false;if(x.length>y.length){var z=x;x=y;y=z}return x.every(function(w){return y.indexOf(w)>=0})}
// How serious a breach looks, from the most sensitive data exposed, then the number of people. Our own fixed rules, not an official score.
var RTH=[[/\bpasswords?\b|passwd|security questions?/i,"passwords"],[/\b(?:payment|credit|debit|bank|prepaid)[ -]cards?\b|card (?:numbers?|details|security)|\bcvv\b/i,"card details"],[/\bbank\b|\biban\b|account balances?/i,"bank details"],[/passport|driver.{0,4} licen[cs]e|social security|\bnational id|government.{0,8} id|identity (?:number|document)|\btax (?:file|id|number)|medicare/i,"ID documents or numbers"],[/health|medical|patient|diagnos|chronic|prescription|disabilit/i,"health information"],[/auth(?:entication)? tokens?|session tokens?|api keys?/i,"sign-in tokens"],[/biometric|fingerprint|private messages|sexual/i,"very private information"]];
var RTM=[[/birth/i,"dates of birth"],[/(?:home|physical|postal|street|residential) address|^addresses$/i,"home addresses"],[/phone|mobile numbers?/i,"phone numbers"],[/contact (?:details|information)/i,"contact details"],[/salar|income|payroll|signature/i,"personal records"]];
var RTV=/^(?:some )?(?:customer|personal|employee|membership|member|user|staff|account|client|guest|company)?\s*(?:details|records|information|info|data|profiles)$/i;
export function brRate(kinds,n){
 var k=(kinds||[]).map(function(x){return String(x).replace(/\b(?:loyalty|membership|rewards?|gift|business|sim)[ -]cards?\b/ig,"")}),f=function(L){for(var i=0;i<L.length;i++)if(k.some(function(x){return L[i][0].test(x.trim())}))return L[i][1];return ""},w=f(RTH);
 if(w)return ["High","exposed "+w];
 if(n>=1e6)return ["Medium","1 million or more people or records affected"];
 w=f(RTM);if(w)return ["Medium","exposed "+w];
 if(!k.length||k.some(function(x){return RTV.test(x.trim())}))return ["",""];
 return ["Low","no highly sensitive data is known to be exposed"];
}
// ---- Patch Tuesday: Microsoft releases fixes on the second Tuesday of each month, around 17:00 to 18:00 UTC.
export function ptDates(now){
 var f=function(y,m){var d=new Date(Date.UTC(y,m,1)).getUTCDay();return Date.UTC(y,m,8+(9-d)%7,16)},n=new Date(now),y=n.getUTCFullYear(),m=n.getUTCMonth(),a=f(y,m);
 return now>=a?{last:a,next:f(y,m+1)}:{last:f(y,m-1),next:a};
}
var PTF=[["Azure and online services",/azure|(?:sharepoint|exchange|365) online\b|copilot|dynamics|dataverse|entra|fabric|power (?:platform|pages|automate|apps|bi)|\bbing\b/i],["Exchange",/exchange/i],["SharePoint",/sharepoint/i],["Office apps",/\boffice\b|\b(?:word|excel|outlook|powerpoint|365 apps)\b/i],["SQL Server",/sql server/i],[".NET and Visual Studio",/\.net\b|visual studio/i],["Edge",/\bedge\b/i],["Windows",/windows/i]];
export function ptFam(a){a=String(a||"").split(";")[0];for(var i=0;i<PTF.length;i++)if(PTF[i][1].test(a))return PTF[i][0];return "Other Microsoft products"}
// rows: every Microsoft fix in the release as [product, severity 0-4, exploited 0/1]. top: candidates for "install first".
export function ptSum(rows,top,now){
 var g={},p={last:ptDates(now).last,next:ptDates(now).next,total:rows.length,crit:0,ex:0};
 rows.forEach(function(r){var k=ptFam(r[0]),x=g[k]=g[k]||{n:k,c:0,crit:0,ex:0};x.c++;if(r[1]===0){x.crit++;p.crit++}if(r[2]){x.ex++;p.ex++}});
 p.groups=Object.keys(g).map(function(k){return g[k]}).sort(function(a,b){return b.ex-a.ex||b.crit-a.crit||b.c-a.c});
 // Microsoft fixes its own online services itself, so they don't belong on a list of things to install.
 p.first=top.filter(function(t){return ptFam(t.affected)!=="Azure and online services"}).slice(0,8);
 return p;
}
// ---- "Worth doing today". Fixed rules and fixed product lists, no AI. 
// [key, device group, vendor, product, name used in "Update …"]. A flaw counts only if both vendor and product match.
var TDP=[
 ["ios","ios",/^apple$/i,/\b(?:ios|ipados|iphone|safari|webkit|multiple products)\b/i,"your iPhone or iPad"],
 ["mac","mac",/^apple$/i,/\b(?:macos|safari|webkit|multiple products)\b/i,"your Mac"],
 ["android","android",/^(?:android|google|qualcomm|samsung|arm|mediatek)$/i,/\bandroid\b|\bpixel\b|\bframework\b|chipsets?|mobile devices|\bmali\b/i,"your Android phone or tablet"],
 ["windows","windows",/^microsoft$/i,/^windows(?! server| admin| defender)/i,"your Windows PC"],
 ["office","app",/^microsoft$/i,/^(?:office|word|excel|outlook|powerpoint|365 apps|microsoft 365 apps)\b(?!.*online)/i,"Microsoft Office"],
 ["chrome","app",/^(?:google|microsoft)$/i,/\b(?:chrome|chromium|edge)\b/i,"Chrome, Edge and similar browsers"],
 ["firefox","app",/^mozilla$/i,/firefox|multiple products/i,"Firefox"],
 ["linux","linux",/^(?:linux|canonical|red hat|sudo|debian)$/i,/kernel|ubuntu|\bsudo\b|enterprise linux|debian/i,"your Linux computer"],
 ["whatsapp","app",/^(?:meta(?: platforms)?|facebook|whatsapp)$/i,/whatsapp/i,"WhatsApp"],
 ["facebook","app",/^(?:meta(?: platforms)?|facebook|instagram)$/i,/^(?:facebook|instagram|messenger|threads)\b/i,"Facebook, Instagram and Messenger"],
 ["telegram","app",/^telegram/i,/telegram/i,"Telegram"],
 ["signal","app",/^signal(?: messenger| foundation)?$/i,/^signal\b/i,"Signal"],
 ["tiktok","app",/^(?:tiktok|bytedance)$/i,/tiktok/i,"TikTok"],
 ["zoom","app",/^zoom\b/i,/zoom|workplace|client/i,"Zoom"],
 ["acrobat","app",/^adobe$/i,/^(?:acrobat|reader)/i,"Adobe Acrobat and Reader"],
 ["winrar","app",/^rarlab$/i,/winrar/i,"WinRAR"],
 ["7zip","app",/^7-?zip$/i,/7-?zip/i,"7-Zip"]
];
var TDR=/^(?:tp-link|d-link|netgear|asus|linksys|zyxel|tenda|netcomm|huawei)$/i,TDEOL=/end[- ]of[- ](?:life|service|support)|no longer supported|\bEoL\b|\bEoS\b|disconnect/i;
// Services most people would recognise. The whole name has to match, so "Apple Hospitality" isn't taken for Apple.
var TDN=new RegExp("^(?:the )?(?:"+("facebook|instagram|whatsapp|messenger|threads|tiktok|snapchat|twitter|x|linkedin|reddit|discord|telegram|signal|pinterest|youtube|twitch|google|gmail|apple|icloud|microsoft|outlook|yahoo|amazon|netflix|spotify|disney\\+?|paypal|ebay|etsy|gumtree|uber(?: eats)?|didi|doordash|deliveroo|menulog|airbnb|booking\\.com|expedia|ticketmaster|ticketek|live nation|adobe|dropbox|zoom|slack|canva|steam|valve|epic games|roblox|nintendo|playstation|sony|xbox|samsung|shein|temu|aliexpress|afterpay|klarna|revolut|openai|chatgpt|lastpass|1password|nordvpn|tinder|bumble|hinge|strava|fitbit|garmin|qantas|virgin australia|jetstar|ryanair|easyjet|british airways|singapore airlines|emirates|air asia|airasia|woolworths|coles|kmart|target|big w|bunnings|aldi|costco|walmart|tesco|ikea|jb hi-?fi|harvey norman|officeworks|myer|david jones|the iconic|asos|h&m|zara|uniqlo|nike|adidas|australia post|dhl|fedex|kfc|mcdonald[’']?s|burger king|domino[’']?s(?: pizza)?|starbucks|dan murphy[’']?s|telstra|optus|vodafone|tpg|t-mobile|at&t|verizon|commonwealth bank|commbank|westpac|nab|anz|hsbc|barclays|medibank|bupa|nib|hcf|ahm|mygov|medicare|toyota|tesla|flight centre|sephora|marriott|hilton").replace(/ /g,"\\s+")+")(?:\\s+(?:group|australia|japan|india|korea|uk|us|usa|europe|canada|singapore|new zealand|nz|online|limited|ltd|inc))*(?:\\s*\\([^)]*\\))?\\.?$","i");
var TDX=/forum|stealer|combo ?list|\brat\b|botnet|malware|leaks?\b|hack/i,TDS=/password|card|\bbank|passport|licen[cs]e|social security|national id|health|medical|token/i;
var TDM=["January","February","March","April","May","June","July","August","September","October","November","December"];
function tdDays(a,now){return (now-Date.parse(a+"T00:00:00Z"))/864e5}
// kev: [{id,added,vendor,product,descr}] · br: [{title,when,cnt,ok,kinds}] · up: {ios:{v,d},macos:{v,d},android:{d},win:[{v,d}]}
// pt: when Microsoft's last monthly updates came out. Every item says when to stop showing it.
export function todoBuild(kev,br,up,pt,now){
 var o={},out=[],day=/^\d{4}-\d\d-\d\d$/,end=function(d,n){return new Date(Date.parse(d+"T00:00:00Z")+n*864e5).toISOString().slice(0,10)};up=up||{};
 kev.forEach(function(k){
  if(!day.test(k.added)||tdDays(k.added,now)>14||tdDays(k.added,now)<-1)return;
  // Old flaws are sometimes added years later. Anyone who updates at all already has those fixes.
  if(+k.id.slice(4,8)<+k.added.slice(0,4)-1)return;
  TDP.forEach(function(p){if(!p[2].test(k.vendor)||!p[3].test(k.product))return;
   var x=o[p[0]];if(!x)out.push(x=o[p[0]]={t:"up",k:p[0],g:p[1],l:"now",n:p[4],d:k.added,cve:[]});if(k.added>x.d)x.d=k.added;if(x.cve.length<3)x.cve.push(k.id)});
  if(TDR.test(k.vendor)){var r="r:"+k.vendor+" "+k.product,e=TDEOL.test(k.descr||"");if(!o[r]&&!/multiple/i.test(k.product))out.push(o[r]={t:e?"stop":"up",k:"router",g:"app",l:"now",n:(k.vendor+" "+k.product).slice(0,70),d:k.added,cve:[k.id]})}
 });
 [["ios",up.ios,14],["mac",up.macos,14],["android",up.android,30]].forEach(function(a){
  var u=a[1];if(!u||!day.test(u.d)||tdDays(u.d,now)<-1)return;var x=o[a[0]];
  if(x){if(u.v&&tdDays(u.d,now)<60)x.v=u.v;return}
  if(tdDays(u.d,now)>a[2])return;var p=TDP.filter(function(q){return q[0]===a[0]})[0];
  out.push(o[a[0]]={t:"up",k:a[0],g:p[1],l:"calm",n:p[4],d:u.d,v:u.v||"",cve:[],m:a[0]==="android"?TDM[+u.d.slice(5,7)-1]:"",e:end(u.d,a[2])})});
 var pd=pt?new Date(pt).toISOString().slice(0,10):"";
 if(pd&&pt<=now&&!o.windows&&tdDays(pd,now)<=14)out.push({t:"up",k:"windows",g:"windows",l:"soon",n:"your Windows PC",d:pd,cve:[],m:TDM[+pd.slice(5,7)-1]});
 (up.win||[]).forEach(function(w){var n=tdDays(w.d,now);if(day.test(w.d)&&n<=14&&n>=-30)out.push({t:"eol",k:"win-eol",g:"windows",l:"soon",n:w.v,d:w.d,cve:[]})});
 br.filter(function(b){return b.ok&&day.test(b.when)&&tdDays(b.when,now)<=14&&tdDays(b.when,now)>=-1&&!TDX.test(b.title)&&!/[A-Za-z]RAT\b/.test(b.title)&&(TDN.test(b.title.trim())||b.cnt>=5e6)})
  .map(function(b){return {t:"br",k:"br",g:"br",l:b.kinds.some(function(c){return TDS.test(c)})?"soon":"calm",n:b.title.slice(0,200).replace(/\s*\(\d{4}\)$/,"").slice(0,80),d:b.when,c:b.cnt||0,kinds:b.kinds.slice(0,20),h:b.hibp?1:0,kn:TDN.test(b.title.trim())?1:0,cve:[]}})
  .sort(function(a,b){return b.kn-a.kn||(a.d<b.d?1:a.d>b.d?-1:b.c-a.c)}).slice(0,4).forEach(function(b){delete b.kn;out.push(b)});
 out.forEach(function(x){x.id=(x.t+":"+x.k+":"+(x.t==="br"||x.k==="router"||x.t==="eol"?x.n+":":"")+x.d).slice(0,140);if(!x.e)x.e=end(x.d,14)});
 var R={stop:0,now:1,soon:2,calm:3},r=function(x){return x.t==="stop"?0:R[x.l]};
 return out.sort(function(a,b){return r(a)-r(b)||(a.t==="br")-(b.t==="br")||(a.d<b.d?1:a.d>b.d?-1:0)}).slice(0,14);
}
// ---- how to ask NVD about a watched name. NVD's keyword search reads only a flaw's description, which often leaves out the
// maker ("iOS", not "Apple iOS"), so well-known makers are found by who reported the flaw, or by product.
// Each entry was checked against NVD's own records. [name, reporter or cpe product, words to search for ($1 = rest of the name)]
var MAKERS=[
 [/^apple\b ?(.*)/,"product-security@apple.com","$1"],
 [/^(?:mozilla )?(firefox|thunderbird)$/,"security@mozilla.org","$1"],
 [/^mozilla$/,"security@mozilla.org",""],
 [/^adobe\b ?(.*)/,"psirt@adobe.com","$1"],
 [/^(?:google )?android$/,"security@android.com",""],
 [/^samsung (?:mobile|galaxy)$/,"mobile.security@samsung.com",""],
 [/^huawei$/,"psirt@huawei.com",""],
 [/^(?:microsoft )?windows(?: (?:1\d|server))?$/,"secure@microsoft.com","windows"],
 [/^microsoft (?:365|office)$/,"secure@microsoft.com","office"],
 [/^microsoft\b ?(.*)/,"secure@microsoft.com","$1"],
 [/^zoom(?: communications)?$/,"security@zoom.us",""],
 [/^trend micro$/,"security@trendmicro.com",""],
 [/^tp-link$/,"f23511db-6c3e-4e32-a477-6aa17d310630",""],
 [/^ubiquiti$/,"fe490ce8-0395-4072-90d8-2707e1bdf984",""],
 [/^qnap$/,"security@qnapsecurity.com.tw",""],
 [/^hikvision$/,"hsrc@hikvision.com",""],
 [/^hp(?: inc)?$/,"hp-security-alert@hp.com",""],
 [/^sonicwall$/,"PSIRT@sonicwall.com",""],
 [/^f5 big-ip$/,"f5sirt@f5.com","big-ip"],
 [/^cpython$/,"cna@python.org",""],
 [/^red hat(?: enterprise linux)?$/,"secalert@redhat.com",""],
 [/^f5 nginx$/,"","nginx"],[/^(?:facebook )?whatsapp$/,"cve-assign@fb.com","whatsapp"],[/^d-link corporation$/,"","d-link"],[/^(?:nodejs|node\.js)$/,"cpe:2.3:a:nodejs:node.js",""],[/^anthropic claude$/,"","claude code"],[/^vercel next\.js$/,"","next.js"],[/^videolan$/,"","vlc"],[/^notepad$/,"","notepad++"]
];
export function nvdPlan(t){
 for(var i=0;i<MAKERS.length;i++){var m=MAKERS[i],r=String(t).toLowerCase().match(m[0]);if(!r)continue;
  var k=m[2].replace("$1",r[1]||"").trim(),o=[];if(m[1])o.push((m[1].indexOf("cpe:")===0?"virtualMatchString=":"sourceIdentifier=")+encodeURIComponent(m[1]));if(k)o.push("keywordSearch="+encodeURIComponent(k));return o.join("&")}
 return "keywordSearch="+encodeURIComponent(t);
}
