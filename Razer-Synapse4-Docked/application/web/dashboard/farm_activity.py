"""Expandable, read-only domain table. All labels use text nodes."""
import json

from log_display import LOCAL_PURPOSES, DOWNLOAD_HOSTS

PANEL = r'''
<article class="reports" id="activity" tabindex="-1" data-title="Network Activity" style="--span:12">
<div class="row"><h2>Network Activity</h2>
<div class="activity-options"><label><input type="checkbox" id="hoverInfo" checked autocomplete="off"> Show Hover Info</label>
<label>History <select id="repeatRange" autocomplete="off" aria-label="Total Events, AO and Total W period">
<option value="14" selected>14 Days</option><option value="all">All Time</option>
</select></label>
<select id="filter" autocomplete="off" aria-label="Network activity filter">
<option value="all" selected>All Events</option><option value="local">Local Requests</option>

<option value="success">Successful Requests</option><option value="http">Blocked Requests · 403</option>
<option value="missing">Not Found · 404</option><option value="other">Response Errors</option>
<option value="connection">TLS Events</option><option value="bypass">Secure</option>
</select></div></div>
<p class="sub">Expand a domain to see its paths and events. <span id="hoverHint">Hover, tap or focus a field for help.</span></p>
<div class="row"><p id="runSummary" class="sub" aria-live="polite"></p><button id="backToday" class="action" hidden>Today</button></div>
<p id="serviceNote" class="sub" role="status" hidden>No ec.razer.com events are available yet.</p>
<div class="table"><table aria-label="Activity by domain with individual events">
<thead><tr id="columns"></tr></thead><tbody id="events"></tbody></table></div>
<button id="more" hidden>Show all</button>
<p class="sub legend-note">Total Events includes first events and Pending Repeats immediately. A log summary never adds a second count. Requests, TLS events and encrypted connection attempts are separate events. Total W counts overlapping request windows once per domain.</p>
<p class="sub" id="repeatNote" hidden></p>
</article>'''

TIP = r'''<div id="explain" role="tooltip" hidden></div>'''

STYLE = r'''
#activity .sub{max-width:none}
.activity-options,.activity-options label{display:flex;align-items:center;gap:8px 15px;flex-wrap:wrap;font-size:13px}
.activity-options label{gap:6px;color:var(--dim);cursor:pointer}
#hoverInfo{accent-color:var(--mint);width:16px;height:16px;margin:0;cursor:pointer}
#hoverInfo:focus-visible{outline:2px solid var(--gold);outline-offset:2px}
#activity.no-help tr.branch td,#activity.no-help th{cursor:default}
#activity .branch-count{font-size:13px;color:var(--dim);text-align:center}
#activity th:nth-child(2){text-align:center}
#activity th:nth-child(3),#activity td:nth-child(3){text-align:left;white-space:normal;overflow-wrap:anywhere}
#activity td:nth-child(4){color:var(--dim);font-size:13px;font-weight:400}
#activity td:nth-child(5){color:var(--blue);font-weight:650}
#activity td:nth-child(6){color:var(--ink)}
#activity td.pending{color:var(--rose)}
#activity td.na{color:var(--dim);font-weight:400}
#activity td small{display:block;font-size:11px}
#activity #columns small{white-space:nowrap}
#activity table{table-layout:auto}
#activity td,#activity th{padding:12px 7px;line-height:1.45}
#activity th{font-size:13px}#activity th[data-help]{cursor:help}
#activity th small{display:block;font-size:11px}
#activity td:nth-child(3){max-width:310px}
#activity td:first-child{max-width:330px}
#activity td:focus-visible,#activity th:focus-visible{outline:2px solid var(--seasonal-accent);outline-offset:-2px}
#activity .domain{background:color-mix(in srgb,var(--sky) 35%,transparent);cursor:pointer}
#activity tr.domain:hover,#activity tr.domain:focus-within{background:var(--halo)}
#activity .domain button{font-weight:600;text-align:left;display:flex;align-items:baseline;gap:10px;padding:0;max-width:100%;overflow-wrap:anywhere}
#activity .domain button:before{content:"▸";color:var(--seasonal-accent);display:inline-block;min-width:12px}
#activity .domain button[aria-expanded=true]:before{content:"▾"}
#activity .domain .type{font-size:13px;color:var(--dim)}
#activity .domain .totals{font-weight:650;color:var(--blue)}
#activity tr.branch td[data-help]{cursor:help}
#activity tr.branch:hover,#activity tr.branch:focus-within{background:color-mix(in srgb,var(--seasonal-accent) 8%,transparent)}
#activity .branch td:first-child{padding-left:30px;color:var(--ink);font-weight:500}
#activity .branch td:first-child:before{content:"↳";color:var(--dim);margin-right:10px}
#activity .branch td:nth-child(3){font-size:13px;color:var(--dim);overflow-wrap:anywhere}
#activity .branch .code{font-size:12px;display:inline-block;border-radius:5px;padding:1px 6px;margin-left:6px;background:var(--sky);color:var(--blue)}
#activity .branch .ok{color:var(--mint)}#activity .branch .deny{color:var(--rose)}#activity .branch .missing{color:var(--gold)}
#activity .na{color:var(--dim);font-weight:400}
#activity .branchMore{padding-left:28px;text-align:left}
#activity .branchMore button,#more{color:var(--seasonal-accent);font-weight:550;font-size:13px}
#explain{position:fixed;z-index:40;pointer-events:none;max-width:min(355px,92vw);padding:12px 15px;background:var(--sky);color:var(--ink);border:1px solid var(--seasonal-accent);border-radius:10px;box-shadow:0 8px 28px #0005;font-size:14px;line-height:1.5;overflow-wrap:anywhere}
#explain b{display:block;color:var(--seasonal-accent);margin-bottom:4px}
@container (max-width:1010px){
 #activity .table{overflow:visible}
 .table table,.table tbody{display:block}
 .table thead{display:none}
 .table tr{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:7px 10px;padding:13px 8px;border-top:1px solid var(--edge)}
 #activity .table td{border:0;padding:0;text-align:left;white-space:normal;max-width:none;font-size:13px;overflow-wrap:anywhere}
 .table td:nth-child(-n+4),.table .placeholder{grid-column:1/-1}
 #activity .branch td:first-child{padding-left:14px}
 #activity .branch td:nth-child(2){display:none}
 #activity .branch td:nth-child(3){padding-left:36px}
 .table td:nth-child(n+4):before,.table .branch-count:after{content:attr(data-label);display:block;font-size:11px;color:var(--dim);font-weight:450}
 #activity .table td:nth-child(4){display:flex;gap:8px;align-items:baseline;font-size:12px}
 #activity .table td .prior-date{display:none}
 #activity .domain td:first-child{grid-column:1/4}
 #activity .domain td:nth-child(2){grid-column:4/5;display:flex;align-items:baseline;justify-content:flex-end;gap:4px;flex-wrap:wrap}
 #activity .table .branchMore{grid-column:1/-1}
}
@container (max-width:420px){
 .table tr{grid-template-columns:repeat(2,minmax(0,1fr))}
 #activity .domain td:first-child,#activity .domain td:nth-child(2){grid-column:1/-1}
 #activity .domain td:nth-child(2){justify-content:flex-start}
}
'''

SCRIPT = 'const downloadHosts='+json.dumps(sorted(DOWNLOAD_HOSTS))+';const purposes='+json.dumps(LOCAL_PURPOSES,separators=(',', ':'))+';'+r'''
const openHosts=new Set(), allPaths=new Set(), tip=id('explain');
const hoverInfo=id('hoverInfo'),hoverKey='razer.dataFarm.hoverInfo',repeatRange=id('repeatRange');
repeatRange.value='14';
id('filter').value='all';
try {hoverInfo.checked=localStorage.getItem(hoverKey)!=='off';}
catch {hoverInfo.checked=true;}
const mdY=s=>{const [y,m,d]=iso(s).slice(0,10).split('-');return Number(m)+'/'+Number(d)+'/'+y;};
const lastSeenDate=node('small');
const fieldLabels=['Domain / Event','Branches','Activity / Path','Last Seen','Today','Pending Repeats','Total Events','Total W'];
const explanations=[
 'Expand the domain to see each method, response, public path or connection event recorded for it.',
 'Each branch represents an event type, method, response or public path. The count includes branches with older summaries.',
 null,
 'The most recent recorded observation in the dashboard time zone. A dash means its time was unavailable.',
 'Counts matching events on the selected day, including repeats and earlier sessions that day. Domains with HTTP activity show requests.',
 'Repeats in open log windows. Already counted in Total Events.',
 'Every matching event counts once, including first events and pending repeats. Total AO describes the repeats in closed summaries.',
 'Total window time. Individual rows add completed windows. The domain counts overlapping windows once. This is independent of connection duration.'
];
const methods={
 GET:'GET asks for a resource, such as a manifest, image or installer.',
 HEAD:'HEAD checks response headers without retrieving a body.',
 OPTIONS:'OPTIONS asks which operations are allowed. A browser often checks this before a cross-origin request.',
 POST:'POST submits data to a service. A blocked POST is refused locally.',
 PUT:'PUT asks to create or replace a resource.',PATCH:'PATCH requests a partial change.',
 DELETE:'DELETE asks to remove a resource.',OTHER:'An HTTP method outside the named set.'
};
const statuses={
 200:'OK. The server accepted the request.',206:'Partial content. The client requested a byte range.',
 301:'Redirect to a different location.',400:'Bad request. The server could not accept the request format.',
 403:'Forbidden. The local server refused the request.',404:'Not found. This server had no matching resource at the time.',
 405:'This method is unavailable for the resource.',416:'The requested byte range is unavailable.',
 503:'The resource or service is temporarily unavailable.'
};
const tlsEvents={
 diagnostic_host_tls_accepted:['TLS handshake','Transport Layer Security (TLS) sets up an encrypted connection. This handshake ended at the local mirror. Upstream forwarding is disabled.'],
 resource_tls_accepted:['TLS handshake','The client and mirror used Transport Layer Security (TLS) to establish an encrypted connection. One connection can carry zero or more HTTP requests.'],
 tls_peer_eof:['TLS disconnect','The peer disconnected before the encrypted connection was established.'],
 tls_sni_or_callback:['TLS rejection','The mirror declined the requested server name during TLS setup.']
};
const tunnelEvents={connected:'Opened',unavailable:'Unavailable',capacity_limit:'Capacity limit'};
function explainable(el,heading,description){
  el.dataset.heading=heading;el.dataset.help=description;
  el.setAttribute('aria-label',heading+'. '+description);
}
function helpFor(target){
  const cell=target?.closest('[data-help]');
  if(!cell||!hoverInfo.checked){tip.hidden=true;return;}
  const rect=cell.getBoundingClientRect();
  tip.replaceChildren(node('b','',cell.dataset.heading),document.createTextNode(cell.dataset.help));
  tip.hidden=false;
  const x=Math.min(rect.left,window.innerWidth-tip.offsetWidth-12);
  const y=rect.bottom+tip.offsetHeight+12>window.innerHeight?rect.top-tip.offsetHeight-8:rect.bottom+8;
  tip.style.left=Math.max(8,x)+'px';tip.style.top=Math.max(8,y)+'px';
}
const activity=id('activity');
function applyHover(){
  tip.hidden=true;
  activity.classList.toggle('no-help',!hoverInfo.checked);
  id('hoverHint').hidden=!hoverInfo.checked;
}
applyHover();
hoverInfo.addEventListener('change',()=>{
  applyHover();
  try {localStorage.setItem(hoverKey,hoverInfo.checked?'on':'off');}
  catch {} // Private or restricted storage still permits the in-page setting.
});
activity.addEventListener('pointerover',e=>{if(e.pointerType!=='touch')helpFor(e.target);});
activity.addEventListener('focusin',e=>helpFor(e.target));
activity.addEventListener('pointerleave',()=>tip.hidden=true);
activity.addEventListener('focusout',()=>tip.hidden=true);
document.addEventListener('pointerdown',e=>{if(!activity.contains(e.target))tip.hidden=true;});
document.addEventListener('keydown',e=>{if(e.key==='Escape')tip.hidden=true;});
window.addEventListener('scroll',()=>tip.hidden=true,true);
fieldLabels.forEach((text,i)=>{
  const th=node('th','',text);
  th.scope='col';
  if(i===3)th.append(lastSeenDate);
  if(i===5)th.append(node('small','','Open Window'));
  if(i>=6)th.append(node('small','','14 Days'));
  if(explanations[i]){th.tabIndex=0;explainable(th,text,explanations[i]);}
  id('columns').append(th);
});
function eventInfo(r){
  const [kind,host,event,method,path,detail]=r.group;
  const grouped=kind==='http'||(kind==='connection'&&event!=='resource_tls_accepted');
  const code=kind==='http'?403:kind==='connection'||kind==='bypass'?null:detail;
  let name,desc,route;
  if(kind==='connection'){
    [name,desc]=tlsEvents[event]||['TLS event','A connection event on this host.'];
    route='Connection';
  }else if(kind==='bypass'){
    name='Secure · '+(tunnelEvents[event]||'Connection');route='Encrypted tunnel';
    desc='Secure uses the original vendor TLS connection. Only the host and connection outcome are visible. HTTPS paths stay encrypted.';
  }else{
    name=String(event).toUpperCase()+' '+method;
    const channel=event==='https'?'HTTPS uses an encrypted connection.':'HTTP uses an unencrypted connection.';
    desc=(methods[method]||methods.OTHER)+' '+code+' · '+(statuses[code]||'HTTP response code.')+' '+channel;
    const operation=kind==='http'?detail:null;
    route=path||'Unknown Path';
    if(kind==='guide'){
      name='Guide · HTTPS GET';
      desc='Docker saved this guide for offline use.';
    }else if(downloadHosts.includes(host)&&kind==='acquired'){
      name='Downloaded · '+name;
      desc+=' Docker downloaded and saved this file.';
    }else if(downloadHosts.includes(host)&&kind==='local'){
      name='Offline · '+name;
      desc+=' Docker served the saved copy offline.';
    }else if(downloadHosts.includes(host)&&(kind==='online'||!path))route='Earlier request';
    if(!path&&!downloadHosts.includes(host))desc+=' No public path was recorded.';
    if(operation)route+=' · '+operation;
    if(kind==='online')desc+=' Earlier guide download.';
    if(kind==='local'&&!downloadHosts.includes(host))desc+=' The mirror handled this request locally.';
  }
  return {...r,kind,host,name,desc,route,code,grouped};
}
function accepts(r,filter){
  switch(filter){
    case 'http':return r.code===403;
    case 'missing':return r.code===404;
    case 'success':return r.code>=200&&r.code<300;
    case 'other':return r.code>=400&&r.code!==403&&r.code!==404;
    case 'local':return r.kind==='local'||r.kind==='acquired';
    case 'bypass':return r.kind==='bypass';
    case 'all':return true;
    default:return r.kind===filter;
  }
}
let activityDay=null, activityDetails=null, dayController=null;
function clearActivityDay(){
  dayController?.abort();dayController=null;activityDay=activityDetails=null;
}
async function selectActivityDay(day){
  clearActivityDay();
  if(!day||day===today()){events();return;}
  activityDay=day;
  const current=dayController=new AbortController();
  const timer=setTimeout(()=>current.abort(),10000);
  events();
  try{
    const res=await protectedFetch('/data-farm-day-'+day+'.json',{signal:current.signal});
    if(!res.ok)throw Error();
    const body=await res.json();
    if(body.day!==day||!Array.isArray(body.live))throw Error();
    if(dayController===current)activityDetails=body.live;
  }catch{if(dayController===current)activityDetails=false;}
  finally{
    clearTimeout(timer);
    if(dayController===current){dayController=null;events();}
  }
}
function returnToday(){
  selected=preview=null;
  clearActivityDay();events();graph();
}
id('backToday').addEventListener('click',returnToday);
function networkGroups(filter,wholeHistory=false){
  const lifetime=wholeHistory||repeatRange.value==='all';
  const rows=new Map(), hosts=new Map();
  let posts=0,last=0;
  const completed=lifetime?data.lifetime?.groups||[]:data.repeats;
  for(const r of completed)rows.set(JSON.stringify(r.group),{...r});
  for(const r of data.observations||[]){
    const total=lifetime?r.total:r.recent;
    if(!total)continue;
    const key=JSON.stringify(r.group);
    rows.set(key,{...rows.get(key),group:r.group,last_seen:r.last_seen,total});
  }
  for(const r of data.live||[]){
    const key=JSON.stringify(r.group);
    rows.set(key,{...rows.get(key),...r});
    const [kind,host,,method,path]=r.group;
    if(r.seen&&kind==='http'&&host==='ec.razer.com'&&method==='POST'&&path==='/7/servicelog/put'){
      posts+=r.seen;last=Math.max(last,r.last_seen);
    }
  }
  id('serviceLink').hidden=!posts;
  id('postCount').textContent=integer(posts);
  id('postUnit').textContent=posts===1?'POST':'POSTs';
  id('postTime').textContent=last?' · '+iso(last).slice(11)+' '+zoneCode(last):'';
  id('postTime').title=last?dateTime(last):'';
  if(activityDay&&!wholeHistory){
    const totals=new Map(rows);rows.clear();
    for(const entry of activityDetails||[]){
      const key=JSON.stringify(entry.group);
      rows.set(key,{...totals.get(key),...entry});
    }
  }
  for(const item of rows.values()){
    const r=eventInfo(item);
    if(!accepts(r,filter))continue;
    if(!hosts.has(r.host))hosts.set(r.host,{host:r.host,items:[],last:0,http:0,tls:0,bypass:0,hasHTTP:false});
    const group=hosts.get(r.host);
    group.last=Math.max(group.last,r.last_seen||0);
    const kind=r.kind==='connection'?'tls':r.kind==='bypass'?'bypass':'http';
    if(kind==='http')group.hasHTTP=true;
    group[kind]+=r.seen||0;
    group.items.push(r);
  }
  for(const group of hosts.values()){
    if(group.tls||group.bypass||group.http)group.hasHTTP=group.http>0;
  }
  return Array.from(hosts.values()).sort((a,b)=>b.http-a.http||b.last-a.last||a.host.localeCompare(b.host));
}
function lastSeen(row,stamp){
  const td=field(row,3,stamp?iso(stamp).slice(11):'—','',null);
  const title=stamp?'Last Seen · '+mdY(stamp)+' '+zoneCode(stamp):'Last Seen · '+dayZone(activityDay||today());
  td.dataset.label=title;
  td.tabIndex=0;
  explainable(td,title,explanations[3]);
  td.setAttribute('aria-label',title+' · '+td.textContent+'. '+explanations[3]);
  if(stamp&&iso(stamp).slice(0,10)!==(activityDay||today()))td.append(node('small','prior-date',mdY(stamp)));
}
function field(row,index,text,cls='',help=explanations[index]){
  const td=node('td',cls,text);
  td.dataset.label=fieldLabels[index]+(index>=6?' · '+repeatPeriod():'');
  if(help){
    td.tabIndex=0;
    explainable(td,td.dataset.label+' · '+text,help);
  }
  row.append(td);
  return td;
}
function branch(r){
  const row=node('tr','branch');
  row.dataset.key=JSON.stringify(r.group);
  const first=field(row,0,r.name,'',r.desc);
  if(r.code){
    const style=r.code===403?'deny':r.code===404?'missing':r.code<300?'ok':'';
    first.append(node('span','code '+style,String(r.code)));
  }
  field(row,1,'','',null).setAttribute('aria-hidden','true');
  field(row,2,r.route,'',r.route==='Unknown Path'?r.desc:explanations[2]);
  lastSeen(row,r.last_seen);
  field(row,4,integer(r.seen));
  repeatCells(row,r.grouped,r.pending,r.additional,r.seconds,r.total);
  return row;
}
function windowTime(seconds,full=false){
  const hours=Math.floor(seconds/3600), minutes=Math.floor(seconds/60)%60;
  if(full)return hours+'h '+minutes+'m '+Math.floor(seconds%60)+'s';
  if(hours<1000)return duration(seconds);
  return (hours>=10000?hours/1000+'Kh':hours+'h')+' '+minutes+'m';
}
function repeatCells(row,grouped,pending,additional,seconds,total,breakdown=''){
  field(row,5,grouped&&!activityDay?integer(pending):'—',grouped&&!activityDay?(pending?'pending':''):'na',
        activityDay?'Pending repeats are only available for today.':grouped?explanations[5]:'This event is counted individually without a log window.');
  const history=grouped?' Total AO · '+integer(additional)+' repeats in completed summaries.':'';
  const hint=total!=null?'Every observation counts once, including first events and open repeats.':
     'This earlier record has no complete event count.';
  const cell=field(row,6,total==null?'—':integer(total),total==null?'na':'',hint+breakdown+history);
  if(grouped&&additional)cell.append(node('small','','AO '+integer(additional)));
  if(!grouped||seconds===null)field(row,7,'—','na','No measured log window duration.');
  else field(row,7,windowTime(seconds||0)).title=windowTime(seconds||0,true);
}
function disposition(r){
  if(r.kind==='guide'||r.kind==='online')return 'Guide';
  if(r.kind==='local'||r.kind==='acquired')return 'Offline';
  if(r.code===403)return 'Blocked';
  if(r.code===404)return 'Not Found';
  if(r.kind==='bypass')return r.group[2]==='connected'?['Secure']:['Secure','Attempt'];
  if(r.kind==='connection')return ({
    tls_peer_eof:'TLS Disconnect',tls_sni_or_callback:'TLS Rejection',
    diagnostic_host_tls_accepted:'TLS Handshake',resource_tls_accepted:'TLS Handshake'
  })[r.group[2]]||'Connection';
  return r.code===503?'503 Unavailable':'HTTP '+r.code;
}
function blockedOnly({host,bypass,hasHTTP}){
  return !downloadHosts.includes(host)&&Object.hasOwn(purposes,host)&&!bypass&&!hasHTTP;
}
function domainMetrics({host,items,hasHTTP},wholeHistory=false){
  let pending=0,additional=0,latest=0,grouped=false,measured=false;
  const sums={http:0,tls:0,bypass:0};
  for(const r of items){
    const kind=r.kind==='connection'?'tls':r.kind==='bypass'?'bypass':'http';
    latest=Math.max(latest,r.last_seen||0);
    if(r.total!=null){sums[kind]+=r.total;measured=true;}
    if(!r.grouped)continue;
    grouped=true;
    pending+=r.pending||0;
    if(kind===(hasHTTP?'http':'tls'))additional+=r.additional||0;
  }
  const summary=wholeHistory||repeatRange.value==='all'?data.lifetime:data;
  const seconds=summary?.domain_seconds?.[hasHTTP?'http':'connection']?.[host];
  const total=measured?sums.http+sums.tls+sums.bypass:null;
  return {latest,seconds,additional,pending,grouped,total,measured,sums};
}
function domain(group,body){
  const {host,items,http,tls,bypass,hasHTTP}=group;
  const open=openHosts.has(host);
  const row=node('tr','domain'),cell=field(row,0,'','',null);
  const button=node('button','',host);
  row.dataset.key=host;
  button.setAttribute('aria-expanded',String(open));
  button.setAttribute('aria-label',(open?'Collapse ':'Expand ')+host);
  cell.dataset.heading=host;
  const tunnel=items.some(r=>r.kind==='bypass');
  const mixed=tunnel&&hasHTTP;
  const purpose=mixed?'Local HTTP responses and separate encrypted connections':tunnel?'Secure · Original vendor TLS':(purposes[host]||'Local resource host');
  cell.dataset.help=purpose+'. '+explanations[0];
  cell.append(button);
  const current=items.filter(r=>r.seen);
  const primary=(current.length?current:items).filter(r=>mixed?(r.kind==='bypass'||r.code!=null):tunnel?r.kind==='bypass':hasHTTP?r.code!=null:r.kind==='connection');
  const blocked=blockedOnly(group);
  const type=blocked?'Blocked':Array.from(new Set((primary.length?primary:items).flatMap(disposition))).join(' · ');
  const count=hasHTTP?http:tunnel?bypass:tls;
  const desc=mixed?'HTTP responses on the selected day. Encrypted connections appear separately.':tunnel?'Tunnel attempts on the selected day, including unsuccessful attempts.':
      hasHTTP?'Matching HTTP responses on the selected day. Each response counts once.':
      'Matching TLS events on the selected day, including disconnects.';
  field(row,1,integer(items.length),'branch-count');
  field(row,2,type,'type',blocked?'Upstream forwarding disabled. Expand for the TLS event. No HTTP response was counted.':undefined);
  const {latest,seconds,additional,pending,grouped,total,measured,sums}=domainMetrics(group);
  lastSeen(row,latest);
  field(row,4,integer(count),'totals',desc);
  const parts=(measured?' HTTP '+integer(sums.http)+' · TLS '+integer(sums.tls)+(tunnel?' · Secure '+integer(sums.bypass):'')+'.':'')+(grouped&&hasHTTP?' AO and Total W refer to HTTP requests.':'');
  repeatCells(row,grouped,pending,additional,seconds??(additional?null:0),total,parts);
  row.addEventListener('click',()=>{
    if(open)openHosts.delete(host);else openHosts.add(host);
    events();tip.hidden=true;
  });
  body.append(row);
  if(!open)return;
  items.sort((a,b)=>(b.seen||0)-(a.seen||0)||(b.additional||0)-(a.additional||0)||a.name.localeCompare(b.name));
  const full=allPaths.has(host);
  for(const r of items.slice(0,full?undefined:12))body.append(branch(r));
  if(items.length>12){
    const more=node('tr'),cell=node('td','branchMore');
    more.dataset.key='more:'+host;
    const toggle=node('button','',full?'Show fewer branches':'Show all '+integer(items.length)+' branches');
    toggle.addEventListener('click',()=>{
      if(full)allPaths.delete(host);else allPaths.add(host);
      events();
    });
    cell.colSpan=8;cell.append(toggle);more.append(cell);body.append(more);
  }
}
function repeatPeriod(){return repeatRange.value==='all'?'All Time':'14 Days';}
function events(){
  if(!data)return;
  const table=id('events'),filter=id('filter').value,hosts=networkGroups(filter);
  for(const i of [6,7]){
    const column=id('columns').children[i];
    column.querySelector('small').textContent=repeatPeriod();
    explainable(column,fieldLabels[i]+' · '+repeatPeriod(),explanations[i]);
  }
  const note=id('repeatNote'),first=data.lifetime?.first_closed;
  note.hidden=repeatRange.value!=='all';
  note.textContent=first?'Earliest saved repeat summary · '+dateTime(first)+'. Older summaries can show AO without a complete event count.':'All Time includes every saved observation.';
  if(hosts.some(g=>g.host==='ec.razer.com'))id('serviceNote').hidden=true;
  const day=activityDay||today();
  const [y,m,d]=day.split('-'),code=dayZone(day);
  lastSeenDate.textContent=Number(m)+'/'+Number(d)+'/'+y+' '+code;
  id('backToday').hidden=!activityDay;
  fieldLabels[4]=activityDay?label(day):'Today';
  const heading=id('columns').children[4];
  heading.textContent=fieldLabels[4];explainable(heading,fieldLabels[4],explanations[4]);
  explainable(lastSeenDate.parentElement,'Last Seen · '+lastSeenDate.textContent,explanations[3]);
  const visibleHTTP=hosts.reduce((n,g)=>n+g.http,0);
  const connectionView=filter==='connection'||filter==='bypass';
  const total=connectionView?hosts.reduce((n,g)=>n+g.tls+g.bypass+g.http,0):visibleHTTP;
  const unit=filter==='connection'?'TLS event':filter==='bypass'?'Secure attempt':'Razer request';
  id('runSummary').textContent=(activityDay?label(day)+', '+y:'Today')+' ('+code+') · '+integer(total)+' matching '+unit+(total===1?'':'s')+' across listed domains.'+
    (activityDay?' History columns still cover '+(repeatRange.value==='all'?'all time.':'the last 14 days through today.'):'');
  const active=document.activeElement, old=table.contains(active)?active.closest('tr'):null;
  const col=old?active.closest('td')?.cellIndex:null;
  const wasHidden=tip.hidden;
  const body=document.createDocumentFragment();
  for(const group of hosts.slice(0,expanded?undefined:6))domain(group,body);
  if(!hosts.length){
    const row=node('tr'),cell=node('td','placeholder',activityDay?(activityDetails===null?'Loading activity…':activityDetails===false?'Activity unavailable. Select the day again to retry.':'No matching activity was recorded for this day.'):filter==='all'?'Waiting for the first network event.':'No matching activity yet.');
    cell.colSpan=8;row.append(cell);body.append(row);
  }
  table.replaceChildren(body);
  if(old){
    const row=Array.from(table.children).find(el=>el.dataset.key===old.dataset.key);
    const target=active.tagName==='BUTTON'?row?.querySelector('button'):row?.cells[col];
    target?.focus({preventScroll:true});
    if(wasHidden)tip.hidden=true;
  }
  id('more').hidden=hosts.length<=6;
  id('more').textContent=expanded?'Show fewer domains':'Show all '+integer(hosts.length)+' domains';
}
activity.addEventListener('click',e=>{
  if(!e.target.closest('.domain'))helpFor(e.target);
});
function filterEvents(value,unfold=false){
  id('serviceNote').hidden=true;
  id('filter').value=value;expanded=unfold;tip.hidden=true;
  if(data&&unfold)for(const group of networkGroups(value))openHosts.add(group.host);
  events();
}
repeatRange.addEventListener('change',()=>{tip.hidden=true;events();});
id('filter').addEventListener('change',()=>filterEvents(id('filter').value));
id('serviceLink').addEventListener('click',event=>{
  event.preventDefault();
  returnToday();
  id('filter').value='all';
  const host='ec.razer.com',index=data?networkGroups('all').findIndex(g=>g.host===host):-1;
  if(index>=6)expanded=true;
  if(index>=0)openHosts.add(host);
  id('serviceNote').hidden=index>=0;
  events();
  const row=Array.from(id('events').children).find(el=>el.dataset.key===host);
  const target=row?.querySelector('button')||activity;
  target.focus({preventScroll:true});
  target.scrollIntoView({block:row?'center':'start'});
  tip.hidden=true;
});
id('localLink').addEventListener('click',()=>{returnToday();filterEvents('local',true);});
id('more').addEventListener('click',()=>{expanded=!expanded;events();});
'''
