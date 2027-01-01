"""Paired daily byte and event bars for the local Data Farm."""
PANEL = r'''
<article id="transfers" data-title="Daily Transfers" style="--span:8">
<div class="row"><h2>Daily Transfers</h2>
<div class="calendar-nav">
<button id="prevMonth" aria-label="Previous month" title="Previous month" disabled>‹</button>
<select id="range" aria-label="Calendar month or recent days in the server time zone" autocomplete="off">
<option value="month">Current Month</option><option value="24h">24 Hours</option><option value="7" selected>7 Days</option><option value="14">14 Days</option><option value="30">30 Days</option></select>
<button id="nextMonth" aria-label="Next month" title="Next month" disabled>›</button>
</div></div>
<small id="periodWarning" hidden role="status">Could not save the chart range. Select it again to retry.</small>
<div class="chart" id="chart" role="group" aria-label="Daily transfer sizes and counts by local date"></div>
<div id="breakdown" class="breakdown" role="group" aria-label="Daily totals and chart controls"></div>
<div id="calendarStatus" role="status" hidden></div>
<small id="coverageNote">The left bar shows data and the right shows activity. Select a day for Network Activity. Select a label to hide or show it. Hover a label for details.</small>
</article>'''
TIP = r'''<div id="barTip" role="tooltip" hidden></div>
<div id="runTip" role="tooltip" hidden><b id="runTipTitle"></b><div id="runTipRows"></div></div>'''
STYLE = r'''
:root{--other:#c8b7ff;--denied:#ff789d;--miss:#ffac60}
.calendar-nav{display:flex;align-items:center;gap:5px;max-width:100%}
.calendar-nav select{min-width:0}
.calendar-nav button{display:grid;place-items:center;border:1px solid var(--edge);border-radius:8px;font-size:20px;line-height:1;width:30px;height:32px}
.calendar-nav button:enabled:hover{color:var(--seasonal-accent);border-color:currentColor}
.calendar-nav button:disabled{opacity:.35;cursor:default}
.chart .day.future{color:var(--dim);opacity:.42;background:color-mix(in srgb,var(--sky) 48%,transparent);cursor:default}
.chart .day.current .axislabel{color:var(--seasonal-accent);font-weight:bold}
#calendarStatus{margin-top:9px;color:var(--dim);font-size:13px}
#runTip{position:fixed;z-index:46;display:flex;flex-direction:column;width:max-content;max-width:min(400px,96vw);color:var(--ink);background:var(--sky);border:1px solid var(--c);border-radius:10px;box-shadow:0 8px 28px #0005;font-size:13px;line-height:1.45;overflow:hidden}
#runTipTitle{padding:10px 14px 8px;color:var(--c)}
#runTipRows{padding:0 14px 5px;overflow:auto;overscroll-behavior:contain;scrollbar-width:thin}
#runTipRows div{border-top:1px solid var(--edge);padding:7px 0}
#runTipRows small{display:block;font-size:12px;color:var(--dim);margin-top:3px}
#transfers .calendar-nav button:focus-visible{outline-offset:0}
#breakdown{display:flex;align-items:center;flex-wrap:wrap;gap:6px 15px;margin-top:10px;padding:10px 13px;background:var(--sky);border-radius:9px;font-size:13px}
#breakdown .counts{width:100%;display:flex;gap:5px 16px;flex-wrap:wrap;align-items:center}
#breakdown b{color:var(--ink);font-weight:600}
#breakdown .datum{display:inline-grid;grid-template-columns:auto auto auto;align-items:center;justify-items:start;column-gap:5px;white-space:nowrap;color:var(--c);font-variant-numeric:tabular-nums}
#breakdown .datum>span{grid-column:2;grid-row:1}
#breakdown .datum>b,#breakdown .datum::after{grid-column:3;grid-row:1}
#breakdown .datum::after{content:attr(data-wide);font-weight:600;visibility:hidden}
#breakdown .datum[data-metric=requests]{grid-template-columns:0 auto auto;margin-left:-5px}
#breakdown>b{white-space:nowrap;min-width:12ch}
#breakdown button{padding:3px 0;min-height:24px;border-radius:4px}
#breakdown button:focus-visible{outline:2px solid var(--seasonal-accent);outline-offset:3px}
#breakdown button:hover span,#breakdown .matched span{text-decoration:underline;text-underline-offset:3px}
#breakdown .symbol{font-style:normal;font-size:.9em;line-height:1}
#breakdown .symbol:empty{width:8px;height:8px;background:currentColor;border-radius:2px}
#breakdown [aria-pressed=false] .symbol{background:none;opacity:.55}
#breakdown [aria-pressed=false] .symbol:empty{border:1px solid currentColor}
#breakdown [aria-pressed=false] span{color:var(--dim);text-decoration:line-through}
#transfers{display:flex;flex-direction:column}
#transfers.sized .chart{flex-basis:170px}
#transfers .chart{display:flex;position:relative;flex:1 1 190px;min-height:178px;height:190px;margin:24px 0 12px;font-size:12px;color:var(--dim)}
.plot{height:calc(100% - 21px);flex:1;min-width:0;display:flex;position:relative;background:repeating-linear-gradient(to top,var(--edge) 0 1px,transparent 1px 25%);border-top:1px solid var(--edge)}
.empty{position:absolute;inset:0;display:grid;place-items:center;pointer-events:none}
.empty span{background:var(--sky);padding:7px 14px;border-radius:6px;font-size:13px}
.chart .y{display:flex;flex-direction:column;justify-content:space-between;text-align:right;margin:-7px 0 14px;flex:0 0 10ch;min-width:0;max-width:23%;padding-right:7px;overflow-wrap:anywhere}
.chart .y.count{flex-basis:9ch;padding:0 0 0 7px;text-align:left;max-width:21%}
.chart .y span{display:block;line-height:1.15}
.chart .day{flex:1;min-width:0;min-height:120px;position:relative;display:flex;align-items:stretch;justify-content:center;gap:var(--bar-gap,3px);padding:0;isolation:isolate;border-radius:4px}
.day:hover,.day[aria-pressed=true]{background:#88bbd212}
.day[aria-pressed=true] .axislabel{color:var(--ink);font-weight:bold}
.chart .day:focus-visible{outline-offset:0;z-index:1}
.chart .bars{display:flex;flex-direction:column-reverse;min-width:0;flex:0 0 min(36%,23px)}
.chart .bar{flex-shrink:0;background:var(--c)}
.chart .bar:last-child{border-radius:2px 2px 0 0}
.chart .bar:hover{filter:brightness(1.12)}
.chart .bars.activity .bar{min-height:3px}
.chart .axislabel{position:absolute;bottom:-22px;white-space:nowrap;left:50%;transform:translateX(-50%)}
#barTip{pointer-events:none;position:fixed;z-index:45;white-space:nowrap;font-size:13px;font-weight:600;color:var(--c);background:var(--sky);padding:6px 10px;border:1px solid var(--edge);border-radius:7px;box-shadow:0 4px 12px #0004}
#breakdown,#coverageNote{flex:none}
#breakdown .counts:last-child{padding-top:6px;border-top:1px solid var(--edge)}
#coverageNote{font-size:12px;color:var(--dim);margin-top:8px}

.board>article.ports{align-self:start}
.ports .port{margin-top:19px}
.ports .port .row{align-items:baseline}
.ports .port .row b{white-space:nowrap}
.ports .track i{min-width:6px}
.ports .track i+i{box-shadow:inset 1px 0 var(--sky)}
.ports .port+.port{border-top:1px solid var(--edge);padding-top:15px;margin-top:15px}
@container(max-width:400px){
 #transfers .chart{font-size:11px}
 #breakdown{font-size:12px;padding:9px 10px;gap:4px 10px}
 #breakdown .counts{gap:4px 10px}
}
'''

SCRIPT = r'''
const metrics={
  v0:['Locally Served','var(--mint)'],v1:['Downloads','var(--gold)'],v2:['Secure','var(--rose)','Secure traffic'],
  requests:['Requests','var(--ink)'],
  local:['Local','var(--mint)'],
  other:['Earlier Replies','var(--other)'],unavailable:['503 Unavailable','var(--gold)'],
  errors:['Errors','#fa9fe0'],blocked:['Blocked','var(--denied)'],
  not_found:['404 Not Found','var(--miss)'],
  tls_connections:['Razer TLS','var(--blue)','Razer TLS handshakes'],
  bypass_tunnels:['Secure','var(--rose)','Secure tunnels'],
  scheduled:['Auto','#64d9ff'],manual:['Manual','#f2e282'],
  retry:['Retry','#bd96ff'],recovered_files:['Recovered','#51e6c7']
};
const metricTitle=key=>metrics[key][2]||metrics[key][0];
const byteKeys=['v0','v1','v2'];
const statusKeys=['local','other','blocked','not_found','unavailable','errors'];
const localRequestLabel=n=>n===1?'Local Request':'Local Requests';
const runSymbols={scheduled:'●',manual:'◆',retry:'■'};
const moreKeys=['tls_connections','bypass_tunnels',...Object.keys(runSymbols),'recovered_files'];
const activityKeys=[...statusKeys,...moreKeys];
const barTip=id('barTip');
function counter(p,key){
  return Object.values(p).reduce((n,port)=>n+(port[key]||0),0);
}
const statusHelp={
  v2:'Bytes sent and received through Secure tunnels.',
  recovered_files:'Resources recovered during all maintenance runs on this day, including retries and reused objects. Run counts are separate. N/A means a measurement is missing.',
  tls_connections:'Completed Razer TLS handshakes. A single connection can carry several HTTP requests or none.',
  bypass_tunnels:'Successful encrypted connections including Avatar and Deals.',
  local:'Local responses include file transfers, HEAD, OPTIONS and redirects. Only resource bytes actually sent count toward Locally Served.',
  unavailable:'HTTP 503. The resource was temporarily unavailable, for example while recovery was pending.',
  errors:'Additional HTTP errors on an approved host. Expand its domain in Network Activity to see the response code.',
  other:'Older totals without enough saved response codes to separate successful checks from errors.',
  blocked:'The mirror refused this request with HTTP 403.',
  not_found:'Each 404 is a missing response. For eligible files, maintenance suspends automatic retries after 3 failed recovery attempts on the same version, at most one attempt per 24 hours. One record per URL stays in recovery_failures.sqlite3. Review it with razer recovery deferred.'
};
function portTrack(parts,label){
  const track=node('div','track');
  track.setAttribute('role','img');
  track.setAttribute('aria-label',label+'. '+parts.map(([name,n])=>name+' '+integer(n)).join(', '));
  const total=parts.reduce((n,p)=>n+p[1],0);
  track.title='Small segments have a minimum width. Hover over a segment for its share.';
  for(const [name,n,color] of parts){
    if(!n)continue;
    const segment=node('i');
    segment.style.flex='0 1 '+100*n/total+'%';
    segment.style.backgroundColor=color;
    const share=100*n/total;
    segment.title=name+' · '+(share<.01?'<0.01':share.toLocaleString('en-US',{maximumFractionDigits:2}))+'%';
    track.append(segment);
  }
  return track;
}
function portRow(name,values){
  const item=node('div','port'),title=node('div','row'),links=node('div','values'),p=values.o;
  const https=values.port==='443';
  title.append(node('b','',name),node('small','',integer(p.razer_requests)+(p.razer_requests===1?' request':' requests')+(https?' · '+id('rangeName').textContent:'')));
  item.append(title);
  const traffic=[['Inbound',p.razer_in||0,'var(--blue)'],['Outbound',p.razer_out||0,'var(--mint)']];
  const sent=(p.bypass_sent||0)+(p.online_sent||0),received=(p.bypass_received||0)+(p.online_received||0);
  if(https||sent||received)traffic.push([metrics.v2[0],sent+received,metrics.v2[1],true]);
  for(const [label,n,color,prefix] of traffic){
    const text=prefix?label+' ':label==='Inbound'?'↓ ':'↑ ';
    const entry=node('span','',text+bytes(n));
    entry.style.color=color;
    entry.title=label+' · '+integer(n)+' bytes';
    if(prefix)entry.title+=' · ↓ '+bytes(sent)+' · ↑ '+bytes(received)+' (client side)';
    links.append(entry);
  }
  item.append(links,portTrack(traffic,'Traffic by direction and Secure'));
  return item;
}
function publishedPorts(p){
  const requests=counter(data.overall||{},'razer_requests');
  id('req').textContent=integer(requests)+(requests===1?' Razer request':' Razer requests');
  const rows=['80','443'].map(port=>{
    const o=p[port]||{};
    return {port,o,in:(o.razer_in||0)+(o.bypass_sent||0)+(o.online_sent||0),out:(o.razer_out||0)+(o.bypass_received||0)+(o.online_received||0)};
  });
  const sum=k=>rows.reduce((n,r)=>n+r[k],0);
  id('ports').replaceChildren(...rows.map(r=>portRow((r.port==='80'?'HTTP':'HTTPS')+' · '+r.port,r)));
  id('portTotal').replaceChildren(node('b','','Both Ports'),node('span','','↓ '+bytes(sum('in'))),node('span','','↑ '+bytes(sum('out'))));
}
const periodSelect=id('range'),previousMonth=id('prevMonth'),nextMonth=id('nextMonth');
let menuSpan='',archive=null,loading=null,preferredPeriod=null;
function monthOffset(month,delta){
  const [year,m]=month.split('-').map(Number);
  return utc(Date.UTC(year,m-1+delta,1)/1000).slice(0,7);
}
function periodMenu(){
  const current=today().slice(0,7),first=(data.first_day||utc(data.since)).slice(0,7);
  if(menuSpan!==first+current){
    const value=preferredPeriod||periodSelect.value,options=[];preferredPeriod=null;
    function option(value,text){
      const item=node('option','',text);
      item.value=value;
      options.push(item);
    }
    const monthName=new Intl.DateTimeFormat(languageUI.locale(),{month:'long',year:'numeric',timeZone:'UTC'});
    for(let m=current;m>=first;m=monthOffset(m,-1)){
      option(m===current?'month':m,monthName.format(new Date(m+'-01T00:00:00Z')));
    }
    option('24h','24 Hours');
    for(const days of [7,14,30])option(String(days),days+' Days');
    periodSelect.replaceChildren(...options);
    periodSelect.value=options.some(v=>v.value===value)?value:'7';
    menuSpan=first+current;
  }
  const choice=periodSelect.value;
  const month=choice==='month'?current:choice.includes('-')?choice:null;
  previousMonth.disabled=(month||current)<=first;
  nextMonth.disabled=!month||month>=current;
  return {month,current};
}
function switchPeriod(){
  preferredPeriod=null;savePeriod();
  selected=preview=null;
  clearActivityDay();events();
  if(loading)loading.abort();
  archive=loading=null;
  graph();
}
periodSelect.addEventListener('change',switchPeriod);
function stepMonth(delta){
  if(!data)return;
  const {month,current}=periodMenu();
  const target=monthOffset(month||current,delta);
  periodSelect.value=target===current?'month':target;
  switchPeriod();
}
previousMonth.addEventListener('click',()=>stepMonth(-1));
nextMonth.addEventListener('click',()=>stepMonth(1));
async function fetchMonth(month){
  const controller=new AbortController();
  loading=controller;
  const timeout=setTimeout(()=>controller.abort(),6000);
  try{
    const reply=await protectedFetch('/data-farm-'+month+'.json',{signal:controller.signal});
    if(!reply.ok)throw Error();
    const report=await reply.json();
    if(loading!==controller||periodSelect.value!==month)return;
    if(report.month!==month||!report.daily||!report.maintenance)throw Error();
    archive=report;
    graph();
  }catch{
    if(loading===controller)id('calendarStatus').textContent='Could not load this month. Retrying at the next refresh.';
  }finally{
    clearTimeout(timeout);
    if(loading===controller)loading=null;
  }
}
function chartPeriod(){
  const {month,current}=periodMenu(),past=month&&month!==current;
  const waiting=past&&archive?.month!==month;
  id('calendarStatus').hidden=!waiting;
  for(const el of [id('chart'),id('breakdown'),id('coverageNote')])el.hidden=!!waiting;
  if(waiting){
    hideRunTip();shownDay=null;maintenance();
    if(!loading){
      id('calendarStatus').textContent='Loading monthly history…';
      fetchMonth(month);
    }
    return null;
  }
  if(periodSelect.value==='24h'){
    return {report:data,count:24,start:(Math.floor(data.updated/3600)-23)*3600,hourly:true};
  }
  if(!month){
    const count=Number(periodSelect.value);
    return {report:data,count,start:Date.parse(today()+'T00:00Z')/1000-(count-1)*86400};
  }
  const [year,m]=month.split('-').map(Number);
  return {report:past?archive:data,count:new Date(Date.UTC(year,m,0)).getUTCDate(),
          start:Date.UTC(year,m-1,1)/1000};
}
function dayCounts(p,runs,recorded){
  const value=key=>recorded?counter(p,key):null;
  const counts={
    tls_connections:value('razer_tls'),bypass_tunnels:recorded?value('bypass_tunnels')+value('online_tunnels'):null
  };
  for(const key of Object.keys(runSymbols))counts[key]=runs[key]??(recorded?0:null);
  for(const key of ['requests',...statusKeys])counts[key]=value('razer_'+key);
  if(recorded)counts.local+=value('razer_online');
  // An older archive may have measured deliveries before per-port classification.
  if(recorded&&p[0]?.local_links!=null&&counts.local===0&&counts.requests===0){
    counts.local=p[0].local_links;
    if(counts.local)counts.requests=null;
  }
  return counts;
}
const maintenanceTitle=key=>({manual:'Manual Maintenance',scheduled:'Automatic Maintenance',
  retry:'Recovery Retry'})[key];
function passText(run){
  const elapsed=run.finished==null?'': ' · '+duration(run.finished-run.began);
  const detail=[];
  for(const [key,title] of [['checked','Verified Records'],['updated','Updated'],['recovered','Recovered'],['upstream_404','Upstream 404'],['suspended','Suspended at end'],['bytes','Downloaded']]){
    if(run[key]!=null)detail.push(title+' '+(key==='bytes'?bytes(run[key]):integer(run[key])));
  }
  return [iso(run.began).slice(11)+' '+zoneCode(run.began)+' · '+outcomes[run.result]+elapsed,detail.join(' · ')];
}
const runTip=id('runTip'),runTipRows=id('runTipRows');
let shownDay,runKey=null,closeTimer,runContent='';
function hideRunTip(){
  clearTimeout(closeTimer);
  if(runKey)fields.get(runKey).item.removeAttribute('aria-describedby');
  runKey=null;runTip.hidden=true;
}
function leaveRunTip(){
  clearTimeout(closeTimer);
  closeTimer=setTimeout(hideRunTip,200);
}
function showRunTip(key){
  const d=shownDay;
  if(!d)return;
  if(runKey!==key)hideRunTip();
  clearTimeout(closeTimer);
  const anchor=fields.get(key).item,records=d.records.filter(r=>r.trigger===key);
  const n=d.counts[key],title=maintenanceTitle(key)+' · '+d.title;
  const signature=JSON.stringify([key,d.day,records,n,serverClock().zone,id('units').value]);
  if(!runKey||signature!==runContent){
    const scroll=runKey?runTipRows.scrollTop:0;
    runContent=signature;
    id('runTipTitle').textContent=title+(n==null?'':' · '+integer(n)+(n===1?' run':' runs'));
    const rows=document.createDocumentFragment();
    if(!records.length)rows.append(node('div','',n==null?'No measurement for this day.':
      n===0?'No runs on this day.':'Individual runs are available for the last 7 days.'));
    for(const r of records){
      const [heading,detail]=passText(r),line=node('div','',heading);
      if(detail)line.append(node('small','',detail));
      rows.append(line);
    }
    runTipRows.replaceChildren(rows);
    runTip.style.setProperty('--c',metrics[key][1]);
    runTip.hidden=false;
    runTipRows.scrollTop=scroll;
  }
  runKey=key;
  anchor.setAttribute('aria-describedby','runTip');
  const rect=anchor.getBoundingClientRect(),above=rect.top-12,below=window.innerHeight-rect.bottom-12;
  const up=above>=Math.min(330,below);
  runTip.style.maxHeight=Math.max(80,Math.min(350,up?above:below))+'px';
  const left=rect.left+(rect.width-runTip.offsetWidth)/2;
  runTip.style.left=Math.max(5,Math.min(window.innerWidth-runTip.offsetWidth-5,left))+'px';
  runTip.style.top=Math.max(5,up?rect.top-runTip.offsetHeight-5:rect.bottom+5)+'px';
}
function runControl(item,key){
  item.addEventListener('pointerenter',e=>{if(e.pointerType!=='touch')showRunTip(key);});
  item.addEventListener('pointerleave',e=>{if(e.pointerType!=='touch')leaveRunTip();});
  item.addEventListener('focus',()=>{if(item.matches(':focus-visible'))showRunTip(key);});
  item.addEventListener('blur',()=>{if(runKey===key)hideRunTip();});
  item.addEventListener('keydown',e=>{
    if(!['ArrowDown','ArrowUp','PageDown','PageUp'].includes(e.key))return;
    e.preventDefault();
    if(runKey!==key)showRunTip(key);
    const step=e.key.startsWith('Page')?runTipRows.clientHeight:40;
    runTipRows.scrollTop+=e.key.endsWith('Up')?-step:step;
  });
}
runTip.addEventListener('pointerenter',()=>clearTimeout(closeTimer));
runTip.addEventListener('pointerleave',e=>{if(e.pointerType!=='touch')leaveRunTip();});
document.addEventListener('pointerdown',e=>{
  if(runKey&&!runTip.contains(e.target)&&!fields.get(runKey).item.contains(e.target))hideRunTip();
});
document.addEventListener('keydown',e=>{if(e.key==='Escape')hideRunTip();});
window.addEventListener('scroll',e=>{if(!runTip.contains(e.target))hideRunTip();},true);
window.addEventListener('resize',hideRunTip);
// Update the values in place so polling and date previews keep keyboard focus.
const breakdown=id('breakdown'),dayLabel=node('b'),fields=new Map();
const selectedSeries=key=>fields.get(key).item.getAttribute('aria-pressed')==='true';
breakdown.append(dayLabel);
function makeField(parent,key){
  const [title,color]=metrics[key],total=key==='requests';
  const item=node(total?'span':'button','datum'),name=node('span','',title+' '),value=node('b','','—');
  item.dataset.metric=key;
  item.style.setProperty('--c',color);
  if(!total){
    item.type='button';
    item.setAttribute('aria-controls','chart');
    item.setAttribute('aria-pressed','true');
    if(runSymbols[key])runControl(item,key);
    else item.title=statusHelp[key]||title;
    const glyph=node('i','symbol',runSymbols[key]?runSymbols[key]+' ':'');
    glyph.setAttribute('aria-hidden','true');
    item.append(glyph);
    item.addEventListener('click',e=>{
      if(runSymbols[key]&&e.pointerType==='touch'&&runKey!==key){showRunTip(key);return;}
      const group=byteKeys.includes(key)?byteKeys:activityKeys;
      if(selectedSeries(key)&&!group.some(k=>k!==key&&!fields.get(k).item.hidden&&selectedSeries(k)))return;
      item.setAttribute('aria-pressed',String(!selectedSeries(key)));
      graph();
    });
  }
  item.append(name,value);
  parent.append(item);
  fields.set(key,{item,value});
}
for(const key of byteKeys)makeField(breakdown,key);
for(const group of [['requests',...statusKeys],moreKeys]){
  const row=node('div','counts');
  for(const key of group)makeField(row,key);
  breakdown.append(row);
}
function daySummary(d){
  if(shownDay?.day!==d.day)hideRunTip();
  shownDay=d;
  dayLabel.textContent=d.title+' · '+d.zone;
  for(const [key,field] of fields){
    const index=byteKeys.indexOf(key);
    const n=index<0?d.counts[key]:d.v[index];
    field.value.textContent=n==null?'N/A':n===0?(key==='recovered_files'?'0':'—'):index<0?integer(n):bytes(n);
    if(!runSymbols[key]){
      const amount=n==null?'No measurement':integer(n)+(index<0?'':' bytes');
      field.value.title=metricTitle(key)+' · '+amount;
      if(metrics[key][2])field.item.setAttribute('aria-label',field.value.title);
    }
  }
  if(runKey)showRunTip(runKey);
}
function scale(max,counts){
  if(counts&&max<=4)return 4;
  const base=10**Math.floor(Math.log10(Math.max(1,max)));
  const nice=[1,1.5,2,2.5,3,4,5,6,8,10].map(v=>v*base).find(n=>n>=max);
  return counts?Math.ceil(nice/4)*4:Math.max(4,nice);
}
const shortCount=new Intl.NumberFormat('en-US',{notation:'compact',maximumSignificantDigits:3});
function axis(peak,counts){
  const scale=node('div',counts?'y count':'y');
  scale.setAttribute('aria-hidden','true');
  for(let i=4;i>=0;i--){
    const n=peak*i/4;
    const text=counts?integer(n):bytes(n);
    const tick=node('span','',counts&&text.length>8?shortCount.format(n):text);
    if(tick.textContent!==text)tick.title=text;
    if(text.length>11)tick.style.fontSize='11px';
    scale.append(tick);
  }
  return scale;
}
let preview=null,hoverPart=null;
function clearBarTip(){
  barTip.hidden=true;
  hoverPart?.classList.remove('matched');
  hoverPart=null;
}
function pointBar(event){
  const target=event.target.closest('[data-bar]');
  if(!target||!id('chart').contains(target)){clearBarTip();return;}
  const key=target.dataset.bar;
  const field=metrics[key];
  if(!field)return;
  clearBarTip();
  barTip.textContent=maintenanceTitle(key)||metricTitle(key);barTip.style.setProperty('--c',field[1]);
  barTip.hidden=false;
  const rect=target.getBoundingClientRect();
  const x=rect.left+rect.width/2;
  const y=event.clientY??rect.top;
  barTip.style.left=Math.max(5,Math.min(window.innerWidth-barTip.offsetWidth-5,x-barTip.offsetWidth/2))+'px';
  const above=y-barTip.offsetHeight-10;
  barTip.style.top=Math.max(5,Math.min(window.innerHeight-barTip.offsetHeight-5,above<5?y+12:above))+'px';
  hoverPart=fields.get(key)?.item;
  hoverPart?.classList.add('matched');
}
id('chart').addEventListener('pointermove',pointBar);
id('chart').addEventListener('pointerleave',clearBarTip);
window.addEventListener('scroll',clearBarTip,true);
function graph(){
  if(!data)return;
  clearBarTip();
  const period=chartPeriod();
  if(!period)return;
  const {count,start,report,hourly}=period,days=[],chart=id('chart'),today=data.today||utc(data.updated);
  const previousFocus=document.activeElement?.dataset?.day;
  for(let j=0;j<count;j++){
    const stamp=start+j*(hourly?3600:86400),time=hourly?iso(stamp):null;
    const date=hourly?time.slice(0,10):utc(stamp),day=hourly?String(stamp):date;
    const p=hourly?report.hourly?.[stamp/3600]:report.daily[date];
    const recorded=!!p&&date<=today;
    const v=recorded?vector(p):byteKeys.map(()=>null);
    let runs=report.maintenance?.days[date]||{},records=report.maintenance?.runs?.[date]||[];
    if(hourly){
      records=records.filter(r=>r.began>=stamp&&r.began<stamp+3600);
      runs={};
      for(const r of records)runs[r.trigger]=(runs[r.trigger]||0)+1;
    }
    const counts=dayCounts(p||{},runs,recorded);
    const totals=report.maintenance?.recovered_files;
    counts.recovered_files=hourly?
      (recorded&&records.every(r=>r.recovered!=null)?records.reduce((n,r)=>n+r.recovered,0):null):
      totals && Object.hasOwn(totals,day) ? totals[day] :
      (recorded && Object.keys(runs).length===0 ? 0 : null);
    const size=v.reduce((n,a,i)=>n+(selectedSeries(byteKeys[i])?a:0),0);
    days.push({day,date,v,records,counts,size,recorded,hourly,
      summary:hourly?hourlyRuns(records):report.maintenance?.summaries?.[date]||hourlyRuns(records),zone:hourly?zoneCode(stamp):dayZone(date),
      title:label(date)+(hourly?' · '+time.slice(11,16):''),axis:hourly?time.slice(11,13):date.slice(-2)});
  }
  // Reserve the widest value in this period so a preview cannot wrap the labels differently.
  for(const [key,field] of fields){
    const i=byteKeys.indexOf(key);
    field.item.dataset.wide=days.reduce((wide,d)=>{
      const n=i<0?d.counts[key]:d.v[i];
      const text=n==null||!n?'N/A':i<0?integer(n):bytes(n).replace(/[KGTPE]B$/,'MB');
      return text.length>wide.length?text:wide;
    },'N/A');
  }
  // Earlier Replies exists only on calendars with legacy, unsplit responses.
  fields.get('other').item.hidden=!days.some(d=>d.counts.other);
  const options=activityKeys.filter(k=>!fields.get(k).item.hidden);
  if(!options.some(selectedSeries))for(const key of options)fields.get(key).item.setAttribute('aria-pressed','true');
  const keys=options.filter(selectedSeries);
  const defaultDay=hourly?days.at(-1):days.find(d=>d.day===today)||days.slice().reverse().find(d=>d.recorded||d.records.length)||days[days.length-1];
  if(selected&&!days.some(d=>d.day===selected)){selected=null;clearActivityDay();}
  if(!days.some(d=>d.day===preview))preview=null;
  const max=Math.max(...days.map(d=>d.size)),maxCount=Math.max(...days.map(d=>keys.reduce((n,k)=>n+(d.counts[k]||0),0)));
  const peak=scale(max,false),cap=scale(maxCount,true),plot=node('div','plot');
  const plotHeight=Math.max(1,(chart.clientHeight||190)-21);
  const stride=Math.ceil(count/(chart.clientWidth<480?5:9));
  const cell=Math.max(1,(chart.clientWidth-110)/count);
  chart.style.setProperty('--bar-gap',Math.max(1,Math.min(5,cell*.09))+'px');
  chart.setAttribute('aria-label',hourly?'Last 24 hourly intervals in server time. Select a bar for that date’s network activity.':'Daily transfers by local date. Left bar in bytes. Right bar counts the visible events and maintenance runs.');
  function pick(){
    const active=days.find(d=>d.day===(preview||selected))||defaultDay;
    for(const b of plot.querySelectorAll('button'))b.setAttribute('aria-pressed',String(b.dataset.day===active.day));
    daySummary(active);maintenance();
  }
  chart.onmouseleave=()=>{preview=null;clearBarTip();pick();};
  function segment(parent,key,n,limit,color,display=n){
    if(!n)return;
    const bar=node('span','bar');
    bar.dataset.bar=key;
    bar.style.height=(100*display/limit)+'%';
    bar.dataset.value=String(n);
    bar.style.setProperty('--c',color);
    parent.append(bar);
  }
  days.forEach((d,index)=>{
    const button=node('button','day'),left=node('span','bars'),right=node('span','bars activity');
    button.dataset.day=d.day;
    button.disabled=d.date>today;
    button.classList.toggle('future',button.disabled);
    button.classList.toggle('current',hourly?d===defaultDay:d.day===today);
    const details=['requests',...options].filter(k=>d.counts[k]!=null)
      .map(k=>metricTitle(k)+' '+integer(d.counts[k]));
    button.setAttribute('aria-label',[(hourly?d.title:d.day)+' '+d.zone,...d.v.map((n,i)=>metrics[byteKeys[i]][0]+' '+(n==null?'unavailable':bytes(n))),...details].join(', '));
    button.addEventListener('mouseenter',()=>{preview=button.disabled?null:d.day;pick();});
    button.addEventListener('focus',()=>{if(button.matches(':focus-visible')){preview=d.day;pick();}});
    button.addEventListener('blur',()=>{if(preview===d.day){preview=null;pick();}});
    button.addEventListener('click',()=>{
      selected=d.day===selected?null:d.day;preview=null;pick();
      selectActivityDay(selected?d.date:null);
    });
    button.addEventListener('keydown',e=>{if(e.key==='Escape'){selected=preview=null;clearBarTip();pick();selectActivityDay(null);}});
    d.v.forEach((n,i)=>{if(selectedSeries(byteKeys[i]))segment(left,byteKeys[i],n,peak,metrics[byteKeys[i]][1]);});
    // Borrow height from larger segments for visibility without changing counts.
    const values=keys.map(k=>d.counts[k]||0);
    const total=values.reduce((s,n)=>s+n,0);
    const floor=Math.min(3*cap/plotHeight,total/Math.max(1,values.filter(Boolean).length));
    const shortfall=values.reduce((s,n)=>s+(n?Math.max(0,floor-n):0),0);
    const surplus=values.reduce((s,n)=>s+Math.max(0,n-floor),0);
    for(const key of keys){
      const n=d.counts[key],color=metrics[key][1];
      const visible=n<=floor?floor:n-(n-floor)*shortfall/(surplus||1);
      segment(right,key,n,cap,color,visible);
    }
    button.append(left,right);
    const anchor=days.indexOf(defaultDay);
    if((index-anchor)%stride===0)button.append(node('span','axislabel',d.axis));
    plot.append(button);
  });
  if(!max&&!maxCount){
    const empty=node('div','empty');
    empty.append(node('span','',days.some(d=>d.recorded)?'No activity for the visible categories':'No traffic measurements for this period'));plot.append(empty);
  }
  chart.replaceChildren(axis(peak,false),plot,axis(cap,true));
  pick();
  if(previousFocus)Array.from(plot.children).find(b=>b.dataset.day===previousFocus)?.focus({preventScroll:true});
}
'''
