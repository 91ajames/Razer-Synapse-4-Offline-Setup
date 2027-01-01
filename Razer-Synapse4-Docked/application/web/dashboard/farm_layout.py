"""One saved dashboard layout per installation. No activity data in the layout."""
import json
import re
import sqlite3
import threading

PANELS = 9
UNITS = ('auto', 'KB', 'MB', 'GB')
NAME = 'layout.json'
_LOCK = threading.Lock()


def validate(value):
    # The locked screen receives only these bounded, numeric panel properties.
    if (type(value) is not dict or set(value) not in ({'units','panels'}, {'units','panels','period'}) or
            not isinstance(value.get('period','7'),str) or
            not re.fullmatch(r'7|14|30|24h|month|[12][0-9]{3}-(?:0[1-9]|1[0-2])',value.get('period','7')) or
            value['units'] not in UNITS or type(value['panels']) is not list or
            len(value['panels']) != PANELS):
        raise ValueError('invalid layout')
    seen=set()
    for entry in value['panels']:
        if type(entry) is not list or len(entry) not in (4,5,6) or any(type(n) is not int for n in entry):
            raise ValueError('invalid panel')
        index,cols,mobile,height=entry[:4]
        if len(entry)>=5 and not 0<=entry[4]<=12:raise ValueError('invalid column')
        card=index<4
        if (index in seen or not 0<=index<PANELS or
                cols and not (3 if card else 4)<=cols<=12 or
                mobile and not (1 if card else 2)<=mobile<=2 or
                height and not (135 if card else 225)<=height<=1800):
            raise ValueError('invalid dimensions')
        if len(entry)==6:
            span=cols or (3 if card else 8 if index==4 else 4 if index==5 else 12)
            if not 1<=entry[4]<=13-span or not 0<=entry[5]<=50000:
                raise ValueError('invalid panel position')
        seen.add(index)
    return value


def defaults():
    return dict(units='auto',panels=[[n,0,0,0] for n in range(PANELS)],period='7')


def current(db):
    import data_farm, vault
    row=db.execute('SELECT body FROM layout WHERE slot=1').fetchone()
    if row:return validate(json.loads(row[0]))
    try:
        return validate(json.loads(vault.safe_read(data_farm.BASE/NAME,2048)))
    except (OSError,ValueError,TypeError,RecursionError):
        return None


def saved():
    import data_farm
    try:
        return current(data_farm._db())
    except (OSError,ValueError,TypeError,RecursionError,sqlite3.Error):
        return None
    finally:
        data_farm.disconnect()


def save(raw):
    import data_farm, vault
    if len(raw)>2048 or not raw:raise ValueError('invalid layout size')
    value=json.loads(raw.decode('utf-8'),object_pairs_hook=vault.feedback.unique)
    with _LOCK:
        try:
            db=data_farm._db()
            with db:
                db.execute('BEGIN IMMEDIATE')
                if isinstance(value,dict) and set(value)=={'period'}:
                    value={**(current(db) or defaults()),**value}
                validate(value)
                db.execute('INSERT OR REPLACE INTO layout VALUES(1,?)',(json.dumps(value,separators=(',',':')),))
        except sqlite3.Error as exc:raise OSError('layout unavailable') from exc
        finally:data_farm.disconnect()
    return value


TOOLBAR = r'''
<div class="heading"><div class="row"><h2>Resource Overview</h2>
<button id="edit" title="Layout and units" aria-label="Layout and units" aria-controls="tools" aria-expanded="false">
<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" aria-hidden="true"><path d="M4 16L16 4q2-2 4 0t0 4L8 20l-5 1zM14 6l4 4"/></svg>Layout</button>
<button type="button" id="openDevices" aria-haspopup="dialog" aria-controls="devicePanel">
<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="2" y="4" width="14" height="11" rx="2"/><path d="M6 19h6m-3-4v4"/><rect x="17" y="10" width="5" height="10" rx="2.5"/></svg>Device &amp; Drivers</button>
<button type="button" id="openStats" aria-haspopup="dialog" aria-controls="statsPanel">
<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 11a9 9 0 1 1 3 7M3 5v6h6M12 7v5l3 2"/></svg>Backup &amp; Restore</button>
<button type="button" id="openSettings" aria-haspopup="dialog" aria-controls="hostPanel">
<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M3 6h4m4 0h10M3 12h10m4 0h4M3 18h4m4 0h10"/><circle cx="9" cy="6" r="2"/><circle cx="15" cy="12" r="2"/><circle cx="9" cy="18" r="2"/></svg>Settings</button></div>
<div class="segment" id="period" role="group" aria-label="Totals period"><button data-range="overall" aria-pressed="false">All time</button><button data-range="session" aria-pressed="false">This run</button><button data-range="today" aria-pressed="true">Today</button></div></div>
<div id="tools" hidden>
<div><b>Edit layout</b><small>Move or resize panels freely. Done aligns and saves the layout for all browsers.</small></div>
<label>Units <select id="units" autocomplete="off"><option value="auto">Auto</option><option>KB</option><option>MB</option><option>GB</option></select></label>
<button id="reset" title="Restore the original order, sizes and automatic units">Default</button>
<button id="cancelLayout">Cancel</button>
<button id="done">✓ Done</button><span id="layoutNotice" role="status" hidden></span></div>
<div id="moveHint" hidden></div>
'''

STYLE = r'''
[hidden]{display:none!important}
main,nav,footer{width:min(1320px,94%)}
nav{min-height:76px;height:auto;padding:14px 0;flex-wrap:wrap}
nav .scene-setting{padding:0;margin-left:auto;gap:10px}
nav .scene-setting select{min-width:0;width:218px;padding:9px}
nav .button{white-space:nowrap}
#edit,#openSettings,#openStats,#openDevices,.grab,.resize{display:inline-flex;align-items:center;gap:5px;font-size:13px;color:var(--dim);border:1px solid transparent;border-radius:7px;padding:4px 7px}
#edit:hover,#openSettings:hover,#openStats:hover,#openDevices:hover,.grab:hover,.resize:hover,#reset:hover{background:var(--surface);color:var(--seasonal-accent);border-color:var(--edge)}
.heading>.row{flex-wrap:wrap;justify-content:flex-start;gap:6px 10px}
#tools{display:flex;position:sticky;top:6px;margin:0 0 16px;gap:12px;align-items:center;flex-wrap:wrap;background:var(--surface);padding:12px 18px;border:1px solid var(--seasonal-accent);border-radius:13px;box-shadow:0 6px 22px #0003;z-index:8}
#tools>div{display:flex;gap:14px;align-items:baseline;flex:1;flex-wrap:wrap}
#tools label{display:flex;gap:7px;align-items:center;font-size:14px}
#tools button{border-radius:8px;font-weight:600;font-size:14px;padding:6px 12px;border:1px solid var(--edge)}
#layoutNotice{flex-basis:100%;font-size:13px;color:var(--gold)}
#done{background:var(--seasonal-accent);color:#0a1a29}
.board{display:grid;gap:16px;grid-template-columns:repeat(12,minmax(0,1fr))}
.board>article{grid-column:span var(--cols,var(--span));position:relative;margin:0;min-width:0;overflow:auto;container-type:inline-size;scroll-margin-top:90px}
.board.packed{display:block;position:relative}
.board.packed>article{position:absolute;top:var(--top,0);left:var(--left,0);width:calc((100% + 16px) * var(--cols,var(--span)) / 12 - 16px)}
.board>article.sized{height:var(--height);align-self:start}
.board>article.card{--span:3;justify-content:safe center;gap:6px}
.board .card strong{overflow-wrap:anywhere;font-size:clamp(23px,2.15vw,34px);line-height:1.2}
.board .card .row{font-size:15px;flex-wrap:wrap;font-weight:600}
.board .card small{font-size:13px;overflow-wrap:anywhere}
.board .row{flex-wrap:wrap}
.board .row small{white-space:normal}
.board .summary{grid-template-columns:repeat(auto-fit,minmax(min(160px,100%),1fr));row-gap:13px}
.summary strong{overflow-wrap:anywhere}
.port .row small{display:flex;gap:10px;flex-wrap:wrap;justify-content:flex-end}
#maintenance .state{display:inline-flex;gap:7px;align-items:center;color:var(--seasonal-accent);font-size:13px;font-weight:600}
.state:before{content:"";background:currentColor;border-radius:50%;width:7px;height:7px}
#maintenance .warn{color:var(--gold)}
#maintenance .schedule{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(220px,100%),1fr));gap:14px;margin-top:14px}
.schedule strong{display:block;font-size:16px;font-weight:560;margin-top:4px}
.schedule span{display:block;font-size:13px;color:var(--dim);margin-top:2px}
#maintenance .summary{margin-top:16px;padding-top:12px;border-top:1px solid var(--edge);grid-template-columns:repeat(auto-fit,minmax(min(144px,100%),1fr))}
#measureLabel{font-size:13px;margin-top:10px;color:var(--dim)}
#localLink{display:inline-block;color:var(--mint);align-self:start;font-weight:550;font-size:13px}
#localLink:hover{text-decoration:underline}
.card svg{flex-shrink:0}
.board .grab,.board .resize{display:none}
.board.editing{display:block;position:relative;isolation:isolate;overflow-anchor:none}
.board.editing>article{position:absolute;overflow:hidden;overflow:clip;border:1px dashed var(--seasonal-accent)}
.board.editing .grab,.board.editing .resize{display:flex;position:absolute;touch-action:none;user-select:none;color:var(--seasonal-accent);background:var(--surface);border-color:var(--edge);z-index:2;padding:2px 8px;line-height:1.2;min-height:21px}
.grab{top:0;left:10px;cursor:grab;font-size:12px}
.grab:before{content:"⠿";font-size:15px;line-height:1}
.resize{bottom:0;right:0;cursor:nwse-resize;font-size:15px}
#moveHint{position:fixed;z-index:20;background:var(--ink);color:var(--sky);font-size:13px;font-weight:650;padding:7px 12px;box-shadow:0 2px 12px #0004;border-radius:7px;pointer-events:none}
.board.editing .front{border-style:solid;box-shadow:0 8px 22px #0004}
.board.editing .moving{opacity:.82;box-shadow:0 10px 32px #0007}
body.dragging{cursor:grabbing;user-select:none}
@container (max-width:780px){
 .summary>div+div{padding-left:0;border:0}
 .summary strong{font-size:18px}
}
@container (max-width:205px){
 .card .row svg{display:none}
 .card .row{line-height:1.25}
}
@container (max-width:400px){
 .legend{font-size:12px;gap:10px}
 .port .row small{font-size:12px}
 .port .row{gap:3px 10px}
}
@media(max-width:970px){
 .board>article{grid-column:span var(--cols,12)}
 .board>article.card{grid-column:span var(--cols,6)}
 nav .scene-setting{order:3;width:100%;justify-content:flex-end}
 nav{gap:9px}
 .board .card strong{font-size:27px}
 #tools>div{display:block}#tools small{display:block}
}
@media(max-width:620px){
 .board{gap:10px;grid-template-columns:repeat(2,minmax(0,1fr))}
 .board>article{grid-column:span var(--mobile,2)}
 .board>article.card{grid-column:span var(--mobile,1)}
 .board .card .row{font-size:13px;gap:4px}
 .board .card strong{font-size:clamp(17px,5vw,23px)}
 .board .card small,#localLink{font-size:12px}
 .board .card .row svg{display:none}
 .board .card .row{white-space:normal;overflow-wrap:anywhere}
 nav .scene-setting{justify-content:space-between}
 nav .scene-setting select{max-width:70%}
 .heading{gap:8px}#tools{gap:8px;padding:10px}
 #tools>div{flex-basis:100%}
 #tools button{padding:5px 8px;font-size:13px}
 #tools small{font-size:12px}
 #tools label{margin-right:auto}
}
@media(max-width:355px){.board>article.card{grid-column:span 2}.brand{max-width:96px}}
'''

SCRIPT = r'''
const board=id('board'),defaults=Array.from(board.children),tools=id('tools');
const desktop=()=>window.innerWidth>970;
const clamp=(n,min,max)=>Math.max(min,Math.min(max,n));
let drag=null,packFrame,draft=null,original=null,layoutSnapshot='',layoutGeneration=0;

// Earlier layouts store order and optional columns. Saved coordinates keep intentional gaps.
function slots(panels){
  const floor=Array(12).fill(0),step=(board.clientWidth+16)/12,positions=new Map();
  const order=Array.from(panels).sort((a,b)=>Number(a.dataset.top||0)-Number(b.dataset.top||0));
  for(const p of order){
    const span=clamp(Math.round((p.offsetWidth+16)/step),1,12),col=Number(p.dataset.col||0);
    const max=12-span;
    let best=null;
    for(let i=0;i<=max;i++){
      if(col&&i!==Math.min(max,col-1))continue;
      const top=Math.max(Number(p.dataset.top||0),...floor.slice(i,i+span));
      if(!best||top<best.top)best={top,left:Math.round(i*step),x:i,span};
    }
    floor.fill(best.top+p.offsetHeight+16,best.x,best.x+span);
    positions.set(p,best);
  }
  return {positions,height:Math.max(...floor)-16};
}
function pack(){
  if(draft)return;
  const custom=defaults.some(p=>p.dataset.col||p.style.getPropertyValue('--cols'));
  const active=desktop()&&custom&&board.clientWidth>0;
  board.classList.toggle('packed',active);
  if(!active){board.style.removeProperty('height');return;}
  const result=slots(board.children);
  for(const [p,slot] of result.positions){
    p.style.setProperty('--top',slot.top+'px');
    p.style.setProperty('--left',slot.left+'px');
  }
  board.style.height=result.height+'px';
}
function queuePack(){
  if(draft)return;
  cancelAnimationFrame(packFrame);packFrame=requestAnimationFrame(pack);
}
window.addEventListener('resize',queuePack);
if(window.ResizeObserver){
  const observer=new ResizeObserver(queuePack);
  defaults.forEach(p=>observer.observe(p));
}

id('units').value='auto';
function layoutRow(p){
  const dim=k=>parseInt(p.style.getPropertyValue(k),10)||0;
  const row=[defaults.indexOf(p),dim('--cols'),dim('--mobile'),dim('--height')];
  if(p.dataset.col)row.push(Number(p.dataset.col));
  if(p.dataset.top!=null)row.push(Number(p.dataset.top));
  return row;
}
function currentLayout(){
  return {units:id('units').value,period:periodSelect.value||'7',panels:Array.from(board.children,layoutRow)};
}
function renderLayout(layout){
  draft=null;
  board.classList.remove('editing');
  for(const [index,cols,mobile,height,col,top] of layout.panels){
    const panel=defaults[index];
    board.append(panel);
    for(const [key,val] of [['--cols',cols],['--mobile',mobile],['--height',height?height+'px':0]]){
      if(val)panel.style.setProperty(key,val);
      else panel.style.removeProperty(key);
    }
    for(const key of ['left','top','width','height','z-index'])panel.style.removeProperty(key);
    if(col)panel.dataset.col=col;else delete panel.dataset.col;
    if(top!=null)panel.dataset.top=top;else delete panel.dataset.top;
    panel.classList.remove('front');
    panel.classList.toggle('sized',!!height);
  }
  id('units').value=layout.units;
  pack();
}
function applyLayout(layout){
  if(!layout||draft||savingPeriod||layoutSnapshot===JSON.stringify(layout))return;
  const choice=layout.period||'7';
  if(choice!==periodSelect.value){
    preferredPeriod=choice;menuSpan='';selected=preview=null;
    if(loading)loading.abort();
    archive=loading=null;
    clearActivityDay();
  }
  renderLayout(layout);
  layoutSnapshot=JSON.stringify(layout);
}
let savingPeriod=false,queuedPeriod=null;
async function savePeriod(){
  queuedPeriod=periodSelect.value;
  if(savingPeriod)return;
  savingPeriod=true;
  id('edit').disabled=true;
  try{
    while(queuedPeriod){
      const period=queuedPeriod;queuedPeriod=null;
      const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),12000);
      try{
        const response=await protectedFetch('/data-farm-layout',{method:'POST',signal:controller.signal,
          headers:{'Content-Type':'application/json'},body:JSON.stringify({period})});
        if(!response.ok)throw Error();
        const saved=await response.json();
        ++layoutGeneration;
        layoutSnapshot=JSON.stringify(saved);
        id('periodWarning').hidden=true;
      }catch{
        id('periodWarning').hidden=false;
      }finally{clearTimeout(timer);}
    }
  }finally{savingPeriod=false;id('edit').disabled=false;}
}
applyLayout(JSON.parse(document.body.dataset.layout||'null'));

function paintBox(p,box){
  const pct=n=>100*n/draft.width+'%';
  p.style.left=pct(box.left);
  p.style.width=pct(box.width);
  p.style.top=box.top+'px';
  p.style.height=box.height+'px';
  draft.height=Math.max(draft.height,box.top+box.height);
  board.style.height=draft.height+'px';
}
function freezeBoard(){
  const bounds=board.getBoundingClientRect(),gap=parseFloat(getComputedStyle(board).columnGap)||16;
  const columns=window.innerWidth<=620?2:12;
  const boxes=new Map();
  for(const p of board.children){
    p.scrollTop=0;
    const r=p.getBoundingClientRect();
    boxes.set(p,{left:r.left-bounds.left,top:r.top-bounds.top,width:r.width,height:r.height});
  }
  draft={boxes,width:bounds.width,height:bounds.height,gap,columns,wide:desktop(),step:(bounds.width+gap)/columns,z:0};
  board.classList.remove('packed');
  board.classList.add('editing');
  for(const [p,box] of boxes)paintBox(p,box);
}
function edit(on){
  hideRunTip();
  tools.hidden=!on;id('edit').hidden=on;
  id('edit').setAttribute('aria-expanded',String(on));
  id('layoutNotice').hidden=true;
  if(on){
    original=currentLayout();
    pack();freezeBoard();
  }
  (on?id('units'):id('edit')).focus({preventScroll:true});
  refreshUnits();
}
function refreshUnits(){summary();graph();maintenance();}
function minSpan(panel){
  return panel.classList.contains('card')?(draft.columns===2?1:3):(draft.columns===2?2:4);
}
const minHeight=p=>p.classList.contains('card')?135:225;
const readingOrder=(a,b)=>a.top-b.top||a.left-b.left;
function snapLayout(){
  const {boxes,columns,step,gap,wide}=draft;
  const items=Array.from(boxes,([p,b])=>{
    const row=layoutRow(p);
    const span=clamp(Math.round((b.width+gap)/step),minSpan(p),columns);
    const left=clamp(Math.round(b.left/step),0,columns-span);
    if(b.resized){
      row[columns===2?2:1]=span;
      if(!wide&&columns===12&&row.length===6)row[4]=Math.min(row[4],13-span);
      row[3]=clamp(Math.round(b.height/8)*8,minHeight(p),1800);
    }
    return {row,left,span,top:Math.round(b.top),height:row[3]||Math.ceil(b.height),
      changed:!!(b.moved||b.resized),resized:b.resized,p};
  });
  if(!items.some(v=>v.changed))return currentLayout();
  if(wide){
    // Snap only on save. A collision may push a panel down, never into a different column.
    for(const v of items.filter(item=>item.changed)){
      const anchors=items.filter(q=>q!==v);
      const nearest=(a,n)=>a.filter(y=>Math.abs(y-n)<=10).sort((x,y)=>Math.abs(x-n)-Math.abs(y-n))[0];
      const tops=anchors.flatMap(q=>[q.top,q.top+q.height+gap,q.top-v.height-gap]);
      v.top=nearest(tops.filter(y=>y>=0),v.top)??Math.round(v.top/8)*8;
      if(v.resized){
        const edges=anchors.map(q=>q.top+q.height-v.top).filter(h=>h>=minHeight(v.p)&&h<=1800);
        v.row[3]=v.height=nearest(edges,v.height)??v.height;
      }
    }
    const floor=Array(columns).fill(0);
    items.sort((a,b)=>a.top-b.top||Number(b.changed)-Number(a.changed)||a.left-b.left);
    for(const v of items){
      const end=v.left+v.span;
      v.top=Math.max(v.top,...floor.slice(v.left,end));
      floor.fill(v.top+v.height+gap,v.left,end);
      v.row[4]=v.left+1;v.row[5]=v.top;
    }
  }
  return {units:id('units').value,period:periodSelect.value||'7',panels:items.sort(readingOrder).map(v=>v.row)};
}
id('edit').addEventListener('click',()=>edit(true));
id('cancelLayout').addEventListener('click',()=>{
  if(drag)return;
  renderLayout(original);edit(false);
});
id('done').addEventListener('click',async()=>{
  const notice=id('layoutNotice'),done=id('done');
  if(drag||done.disabled||!draft)return;
  const layout=snapLayout();
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),12000);
  done.disabled=true;done.textContent='Saving…';notice.hidden=true;
  board.inert=true;
  id('units').disabled=id('reset').disabled=id('cancelLayout').disabled=true;
  try{
    const response=await protectedFetch('/data-farm-layout',{method:'POST',signal:controller.signal,
      headers:{'Content-Type':'application/json'},body:JSON.stringify(layout)});
    if(!response.ok)throw Error();
    const saved=await response.json();
    renderLayout(saved);
    layoutSnapshot=JSON.stringify(saved);++layoutGeneration;
    edit(false);
  }catch{
    notice.textContent='Layout could not be saved. Try Done again.';
    notice.hidden=false;
  }finally{
    clearTimeout(timer);
    done.disabled=false;done.textContent='✓ Done';board.inert=false;
    id('units').disabled=id('reset').disabled=id('cancelLayout').disabled=false;
  }
});
id('units').addEventListener('change',refreshUnits);
id('reset').addEventListener('click',()=>{
  if(drag)return;
  renderLayout({units:'auto',panels:defaults.map((_,i)=>[i,0,0,0])});
  refreshUnits();freezeBoard();
});

function raisePanel(panel){
  for(const p of defaults)p.classList.toggle('front',p===panel);
  panel.style.setProperty('z-index',String(++draft.z));
}
function adjust(panel,start,resize,dx,dy){
  const b={...start},width=draft.width;
  if(resize){
    b.width=clamp(start.width+dx,minSpan(panel)*draft.step-draft.gap,width-start.left);
    b.height=clamp(start.height+dy,minHeight(panel),1800);
    b.resized=true;
  }else{
    b.left=clamp(start.left+dx,0,width-start.width);
    b.top=clamp(start.top+dy,0,30000);
    b.moved=true;
  }
  draft.boxes.set(panel,b);paintBox(panel,b);
  const text=resize?Math.round(b.width)+' × '+Math.round(b.height)+' px':
    Math.round(b.left)+' px across · '+Math.round(b.top)+' px down';
  return text;
}
function locate(e){
  const d=drag;
  if(!d||e.pointerId!==d.pointer)return;
  d.x=e.clientX;d.y=e.clientY;
  const dx=(d.x-d.startX)*draft.width/board.clientWidth,dy=d.y-d.startY+window.scrollY-d.scroll;
  if(!d.changed&&Math.abs(dx)+Math.abs(dy)<3)return;
  d.changed=true;
  const hint=id('moveHint');
  hint.textContent=adjust(d.panel,d.start,d.resize,dx,dy);
  hint.hidden=false;
  hint.style.left=clamp(d.x+14,4,window.innerWidth-hint.offsetWidth-6)+'px';
  hint.style.top=clamp(d.y+15,4,window.innerHeight-hint.offsetHeight-5)+'px';
}
function scrollEdge(now){
  if(!drag)return;
  const d=drag;
  const edge=d.y<42?-1:d.y>window.innerHeight-42?1:0;
  if(edge&&d.changed){
    const step=Math.min(8,(now-d.frameTime)*.24);
    window.scrollBy(0,edge*step);
    locate({clientX:d.x,clientY:d.y,pointerId:d.pointer});
  }
  d.frameTime=now;
  d.frame=requestAnimationFrame(scrollEdge);
}
function finishDrag(e){
  if(!drag||e.pointerId!==drag.pointer)return;
  const d=drag;
  if(e.type==='pointerup')locate(e);
  else{draft.boxes.set(d.panel,d.start);paintBox(d.panel,d.start);}
  drag=null;
  cancelAnimationFrame(d.frame);
  d.panel.classList.remove('moving');
  document.body.classList.remove('dragging');
  id('moveHint').hidden=true;
}
for(const panel of defaults){
  for(const resize of [false,true]){
    const handle=node('button',resize?'resize':'grab',resize?'⤡':'Move');
    const label=panel.dataset.title;
    handle.title=(resize?'Resize ':'Move ')+label+' with the pointer or arrow keys';
    handle.setAttribute('aria-label',handle.title);
    panel.append(handle);
    handle.addEventListener('pointerdown',e=>{
      if(drag||e.button!==0||!draft)return;
      e.preventDefault();
      handle.setPointerCapture(e.pointerId);
      drag={panel,resize,start:draft.boxes.get(panel),pointer:e.pointerId,startX:e.clientX,startY:e.clientY,
         x:e.clientX,y:e.clientY,scroll:window.scrollY,frameTime:performance.now()};
      raisePanel(panel);
      panel.classList.add('moving');
      document.body.classList.add('dragging');
      drag.frame=requestAnimationFrame(scrollEdge);
    });
    handle.addEventListener('pointermove',locate);
    for(const type of ['pointerup','pointercancel','lostpointercapture'])handle.addEventListener(type,finishDrag);
    handle.addEventListener('focus',()=>{if(draft)raisePanel(panel);});
    handle.addEventListener('keydown',e=>{
      if(!draft||drag)return;
      const x=Number(e.key==='ArrowRight')-Number(e.key==='ArrowLeft');
      const y=Number(e.key==='ArrowDown')-Number(e.key==='ArrowUp');
      if(!x&&!y)return;
      e.preventDefault();
      const box=draft.boxes.get(panel);
      adjust(panel,box,resize,x*(e.shiftKey?8:draft.step),y*(e.shiftKey?8:32));
    });
  }
}
if(window.ResizeObserver){
  let lastWidth=0;
  new ResizeObserver(entries=>{
    const width=Math.round(entries[0].contentRect.width);
    if(width!==lastWidth){lastWidth=width;graph();}
  }).observe(id('chart'));
}
'''
