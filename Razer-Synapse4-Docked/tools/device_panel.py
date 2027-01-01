"""Signed-in Data Farm device and file browser. Filter locally without query logging."""
PANEL = r'''
<dialog id="devicePanel" aria-labelledby="deviceTitle">
<header><div><small>DATA FARM &nbsp; / &nbsp; RESOURCE OVERVIEW</small>
<h2 id="deviceTitle">Device &amp; Drivers</h2></div>
<div class="di-actions">
<button type="button" id="deviceExport" disabled><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4"/></svg>Download TXT Resources</button>
<button type="button" aria-label="Close Device and Drivers" id="deviceClose">Close &nbsp; ×</button></div></header>
<p id="deviceExportStatus" role="status">Four TXT files include catalog URLs, server-observed devices and any profile settings currently open.</p>
<div class="di-nav" id="deviceViews" role="group" aria-label="Catalog views"></div>
<div class="di-tools">
<input id="deviceQuery" type="search" placeholder="Search name, decimal ID, hex PID, setting, file or SHA-256" aria-label="Search device or file" maxlength="240" autocomplete="off" spellcheck="false">
<input hidden id="profileSource" type="file" accept=".synapse4" aria-label="Open saved Synapse profile">
<button id="profileOpen" type="button" class="di-link" disabled>Open profile</button>
<select id="deviceFilter" aria-label="Filter the inventory">
<optgroup label="Connections">
<option value="models" selected>All devices</option><option value="all">All connections</option>
<option value="server">Server-observed models</option><option value="discovery">Discovery</option>
<option value="hardware">Extracted identifiers</option><option value="directories">Product directories</option>
<option value="withrecords">Models with archive records</option><option value="withoutrecords">Models without archive records</option>
<option value="drivers">Windows driver evidence</option><option value="versions">Multiple driver packages</option>
<option value="usb">USB driver IDs</option><option value="hid">HID driver IDs</option>
<option value="legacy">Legacy and console catalogs</option><option value="bt">Bluetooth drivers</option><option value="profile">Profile and Hardware Readings</option>
</optgroup>
<optgroup label="Documented features"><option value="lighting">Lighting</option>
<option value="polling">Polling rate</option><option value="power">Power and battery</option>
<option value="local">Local lighting manifests</option></optgroup>
<optgroup label="Device resources">
<option value="driverfiles">Original driver packages</option><option value="urls">Binary URLs</option>
<option value="binaries">Preserved binaries</option><option value="verified">Checksum matches</option>
<option value="installers">Installer manifests</option><option value="mwmanifest">Middleware manifests</option>
<option value="uimanifest">UI manifests</option><option value="lights">IDs with lighting URLs</option>
<option value="libraries">Native libraries</option><option value="otherfiles">Shared and other records</option><option value="files">All files and gaps</option>
<option value="delivery">Served device resources</option><option value="preserved">Stored device resources</option><option value="held">Held for review</option>
<option value="unconfirmed">Unconfirmed device references</option><option value="manuals">Device guides</option>
<option value="capabilities">Connection details</option><option value="articles">Firmware references</option>
<option value="indexed">Indexed on this server</option><option value="different">Different revision</option>
<option value="unlisted">No matching index entry</option><option value="retry">Recovery history</option>
<option value="collision">Shared filenames</option><option value="nested">Nested installers</option><option value="firmware">Firmware updaters</option><option value="middleware">Middleware and THX</option><option value="manifest">Manifests</option><option value="manufacturer">Manufacturer SHA-256</option><option value="unresolved">Unresolved</option><option value="quarantine">Quarantine</option><option value="historical">Historical</option></optgroup></select>
</div>
<div id="profileBar" hidden><span id="profileState" role="status"></span>
<select id="profileSlot" aria-label="Saved profile" hidden></select>
<button class="di-link" type="button" id="profileClear">Clear</button></div>
<p id="deviceTotal" role="status">Loading models…</p>
<div class="di-grid">
<div id="deviceResults" aria-label="Matches" role="group"></div>
<section id="deviceDetail" aria-label="Details" tabindex="0"></section></div>
<p class="di-caption">Server-observed covers requests from all PCs in the last 7 days. Request history cannot confirm connected hardware.</p>
</dialog>'''
STYLE = r'''
#devicePanel{box-sizing:border-box;color:var(--ink);width:min(1200px,96vw);max-width:96vw;height:min(895px,94dvh);max-height:94dvh;background:var(--sky);border:1px solid var(--edge);border-radius:20px;padding:22px;font-size:14px;box-shadow:0 24px 80px #0007}
#devicePanel[open]{display:flex;flex-direction:column;gap:12px}
#devicePanel::backdrop{background:#020b14bd;backdrop-filter:blur(4px)}
#devicePanel header,.di-tools,#devicePanel .di-head{display:flex;gap:12px;justify-content:space-between;align-items:center;flex-wrap:wrap}
#devicePanel .di-actions{display:flex;align-items:center;flex-wrap:wrap;gap:8px}
#deviceExport{background:var(--mint);color:#062620;display:inline-flex;align-items:center;justify-content:center;gap:7px;padding:10px 14px;font:inherit;font-weight:650;border:1px solid transparent;border-radius:8px}
#deviceExport:disabled{opacity:.6;cursor:default}
#deviceExport:enabled:hover{filter:brightness(1.07)}
#deviceExportStatus{font-size:13px;color:var(--dim)}
#deviceExportStatus[data-error="true"]{color:var(--gold)}
#devicePanel .di-sneki{width:36px;height:36px;object-fit:contain;float:right;margin:0 0 4px 8px}
#devicePanel #deviceDetail>.di-sneki{width:48px;height:48px}
#devicePanel .di-features dd{min-width:0;overflow-wrap:anywhere}
@media(prefers-reduced-motion:reduce){#devicePanel .di-sneki{display:none}}
#devicePanel .di-name{display:block;font-size:15px;line-height:1.35;font-weight:600;margin:3px 0}
#devicePanel .di-seen{font-size:12px;display:block;color:var(--dim);margin-top:6px}
#devicePanel .di-summary{font-size:13px;color:var(--dim);line-height:1.55;background:var(--sky);border-radius:9px;padding:10px 13px}
#devicePanel .di-summary b{color:var(--mint);display:block}
#devicePanel .di-summary span{display:block}
#devicePanel h2{font-size:24px;letter-spacing:-.035em}#devicePanel header small{font-size:11px;letter-spacing:.11em;color:var(--mint);font-weight:700}
.di-tools>* ,#deviceClose,#devicePanel .di-link{font:inherit;color:var(--ink);border:1px solid var(--edge);border-radius:8px;background:var(--surface);padding:9px 12px;max-width:100%}
#deviceQuery{min-width:125px;flex:1 1 245px}#deviceQuery::placeholder{color:var(--dim)}#devicePanel :focus-visible{outline:2px solid var(--mint);outline-offset:-2px}
#deviceTotal,#devicePanel .di-caption,#devicePanel small{font-size:13px;color:var(--dim)}
.di-grid{display:grid;grid-template-columns:minmax(235px,35%) minmax(0,1fr);min-height:0;flex:1;gap:12px}
#deviceResults,#deviceDetail{min-width:0;scrollbar-gutter:stable;padding-inline-end:12px;overflow:auto;overscroll-behavior:contain;scrollbar-color:var(--edge) transparent;border:1px solid var(--edge);border-radius:12px;background:var(--surface)}
#deviceResults button{font:inherit;width:100%;display:block;text-align:left;padding:12px 14px;border-bottom:1px solid var(--edge);border-left:3px solid transparent;overflow-wrap:anywhere}
#deviceResults button:hover,#deviceClose:hover,#devicePanel .di-link:hover{color:var(--mint)}
#deviceResults [aria-pressed=true]{background:color-mix(in srgb,var(--mint) 10%,transparent);border-left-color:var(--mint)}
#devicePanel .di-kicker{display:block;color:var(--mint);font:600 12px/1.5 ui-monospace,monospace;letter-spacing:.02em}
#deviceDetail{padding:20px;overflow-wrap:anywhere}
#devicePanel h3{font-size:22px;line-height:1.23;letter-spacing:-.03em;margin:6px 0 12px}
#devicePanel h4{font-size:14px;margin:18px 0 6px}
#devicePanel .di-note{color:var(--gold);background:var(--sky);border-radius:7px;padding:10px 12px;margin:10px 0}
#devicePanel .di-link{font-size:13px;padding:5px 10px;margin:4px 6px 2px 0}
#devicePanel .di-head{gap:5px}
#devicePanel details{padding:8px 0;margin:4px 0;border-top:1px solid var(--edge)}
#devicePanel summary{cursor:pointer;color:var(--blue);font-weight:600;overflow-wrap:anywhere}
#devicePanel code{display:block;white-space:normal;line-height:1.55;font-size:12px;color:var(--ink);background:var(--sky);margin:6px 0;padding:8px;border-radius:7px;overflow-wrap:anywhere;user-select:all}
#devicePanel .di-meta{display:block;color:var(--dim);margin:3px 0;font-size:13px}
#devicePanel .di-features{display:grid;grid-template-columns:6.5em minmax(0,1fr);margin:8px 0 14px;line-height:1.5}
#devicePanel .di-features dt,#devicePanel .di-features dd{margin:0;border-top:1px solid var(--edge);padding:9px 0}
#devicePanel .di-features dt{overflow-wrap:anywhere;padding-inline-end:9px;color:var(--mint);font-weight:600}
#devicePanel .di-features dd>div+div{margin-top:4px}
#devicePanel .di-features .di-missing{color:var(--dim)}
#devicePanel [hidden]{display:none!important}
#devicePanel #profileBar:not([hidden]){display:flex;align-items:center;gap:9px;flex-wrap:wrap;font-size:13px;border-radius:8px;background:var(--surface);padding:6px 12px}
#profileState{flex:1 1 150px;color:var(--mint)}
#profileState[data-error=true]{color:var(--gold)}
#devicePanel #profileSlot{padding:4px 8px;width:auto;max-width:160px}
#devicePanel .di-profile{margin:12px 0;padding:12px 14px;background:var(--sky);border-radius:9px}
#devicePanel .di-profile h4{margin:0 0 6px}
#devicePanel .di-profile .di-features{grid-template-columns:minmax(115px,1fr) 1fr;margin-bottom:4px}
#devicePanel .di-profile .di-features dd{font-variant-numeric:tabular-nums}
#devicePanel .di-profile .di-link{margin:8px 0 3px}
#devicePanel .di-firmware a{display:inline-block;color:var(--mint)}
#devicePanel .di-firmware dt{align-self:stretch}
#devicePanel .di-coverage{margin:10px 0 14px}
#devicePanel .di-coverage button[data-record]{display:block;white-space:normal;margin-top:10px;text-align:start}
#devicePanel .di-guide a{display:block;color:var(--mint);text-underline-offset:3px}
#devicePanel .di-guide a code{text-decoration:underline}
#devicePanel .di-guide a:focus-visible{outline:2px solid var(--mint);outline-offset:3px}
#devicePanel .di-guide code{display:block;color:inherit;overflow-wrap:anywhere;direction:ltr;text-align:left;user-select:all;-webkit-user-select:all}
#devicePanel .di-file-link{display:block;color:inherit;text-decoration:none}.di-file-link:hover code,.di-file-link:focus-visible code{color:var(--mint);text-decoration:underline}
#devicePanel .di-review{border-inline-start:3px solid var(--gold);padding:12px 14px;background:var(--sky);border-radius:8px;margin:12px 0}
#devicePanel .di-review h4{color:var(--gold);margin:0 0 9px}
#devicePanel .di-review dd{user-select:text;overflow-wrap:anywhere}
#devicePanel .di-review dl{margin-bottom:0}
.di-guide:empty{min-height:1.4em}
#devicePanel .di-coverage progress{display:block;width:100%;height:7px;accent-color:var(--mint);margin:8px 0}
#devicePanel .di-coverage .di-link{max-width:100%;overflow-wrap:anywhere;text-align:left}
#devicePanel .di-checks{border-left:3px solid var(--blue);padding:2px 0 2px 12px;line-height:1.5}
#devicePanel .di-checks p+p{margin-top:5px}
#devicePanel .di-cell{padding:6px 0 10px;border-bottom:1px solid var(--edge)}
#deviceViews{display:flex;gap:5px;align-items:center;overflow-x:auto;flex-shrink:0;padding:0 0 6px;border-bottom:1px solid var(--edge)}
#deviceViews button{border:1px solid transparent;border-radius:8px;padding:8px 10px;color:var(--dim);font:inherit;font-size:13px;white-space:nowrap}
#deviceViews button:hover,#deviceViews button[aria-pressed=true]{background:color-mix(in srgb,var(--mint) 10%,transparent);color:var(--mint)}
#deviceViews button[aria-pressed=true]{border-color:color-mix(in srgb,var(--mint) 30%,transparent)}
#deviceViews small{font-size:12px;font-variant-numeric:tabular-nums;margin-left:7px;color:inherit}
#devicePanel .di-entry{display:flex;width:100%;align-items:center;justify-content:space-between;gap:12px;border:0;border-bottom:1px solid var(--edge);border-radius:0;text-align:left;font:inherit;padding:12px 0;margin:0}
#devicePanel .di-entry b{font-size:16px;font-variant-numeric:tabular-nums;color:var(--mint)}
#devicePanel .di-entry:hover{color:var(--mint)}
#devicePanel .di-intro{font-size:13px;line-height:1.55;color:var(--dim);margin:8px 0 12px}
#devicePanel #deviceDetail button{max-width:100%;white-space:normal;overflow-wrap:anywhere;text-align:left}
#deviceFilter{max-width:255px}
@media(max-width:780px){#deviceViews{flex-wrap:wrap;gap:2px}#deviceViews button{font-size:12px;padding:5px 6px}#deviceViews small{margin-left:4px}#deviceFilter{max-width:100%}}
@media(max-width:680px){#devicePanel{padding:13px;gap:9px!important;border-radius:12px;height:94dvh}#devicePanel header small{display:none}#devicePanel h2{font-size:19px}.di-tools{gap:7px}#devicePanel select{width:100%}.di-grid{grid-template-columns:1fr;grid-template-rows:minmax(75px,30%) minmax(0,1fr);gap:8px}#deviceDetail{padding:12px}#devicePanel h3{font-size:18px}#devicePanel .di-caption{font-size:11px}#devicePanel #deviceResults button{padding:7px 9px}#deviceTotal{font-size:12px}
#devicePanel .di-actions{flex:1;justify-content:space-between}#deviceExport{font-size:13px;padding:8px 10px}
#deviceExportStatus{font-size:12px}#devicePanel .di-sneki{width:36px;height:36px;object-fit:contain;float:right;margin:0 0 4px 8px}
#devicePanel #deviceDetail>.di-sneki{width:48px;height:48px}
#devicePanel .di-features dd{min-width:0;overflow-wrap:anywhere}
@media(prefers-reduced-motion:reduce){#devicePanel .di-sneki{display:none}}
#devicePanel .di-name{font-size:14px}}
@media(max-width:480px),(max-height:535px){#devicePanel[open]{display:block;overflow:auto}#devicePanel .di-grid{display:block}
#devicePanel header,#devicePanel .di-tools,#devicePanel #deviceTotal,#devicePanel #deviceExportStatus{margin-bottom:9px}
#devicePanel #deviceResults{max-height:24dvh;margin-bottom:9px}#devicePanel #deviceDetail{max-height:none;overflow:visible}
#devicePanel .di-caption{margin:8px 0}#devicePanel .di-actions{flex-basis:100%}}

'''
SCRIPT = r'''
function setupDevicePanel(){
  const panel=id('devicePanel'),list=id('deviceResults'),card=id('deviceDetail');
  const filter=id('deviceFilter'),query=id('deviceQuery'),total=id('deviceTotal');
  const fileViews=['driverfiles','binaries','verified','installers','mwmanifest','uimanifest','libraries','otherfiles','delivery','preserved','held','collision','nested','indexed','different','unlisted','retry','firmware','middleware','files','manifest','manufacturer','unresolved','quarantine','historical'];
  const held=r=>['historical','unresolved','quarantine'].includes(r.kind)||r.role_review;
  const labels={manufacturer:'Manufacturer SHA-256 matched',manifest:'Manifest',application:'Application · MD5 matched',
    historical:'Historical only',unresolved:'Expected original missing',quarantine:'Quarantined variant'};
  let data=null,connections=[],files=[],chosen=null,controller,exportRequest;
  const download=id('deviceExport'),notice=id('deviceExportStatus');
  const explanation=notice.textContent;
  const seen=k=>data.server_models?.[k];
  const servedDay=k=>seen(k)?.served||'';
  const nav=id('deviceViews'),placeholder=query.placeholder;
  const grouped=['models','withrecords','withoutrecords'];
  const scope=()=>filter.value==='server'?'Four TXT files include server lists, observed models, their manifest URLs and any open profile settings.':explanation;
  const alpha=new Intl.Collator('en',{numeric:true,sensitivity:'base'});
  let currentKey='',trail=[],urlRows=[];
  const compare=([a,r],[b,t])=>alpha.compare(r.name,t.name)||a.localeCompare(b);
  const version=r=>r.versions.join(' / ')||r.declared.join(' / ');
  const byVersion=(a,b)=>alpha.compare(version(data.files[b]),version(data.files[a]))||a.localeCompare(b);
  const fileLabel=(h,r)=>[r.names[0]||h.slice(0,12),r.products.length?'0x'+r.products.join(' / 0x'):'',h.slice(0,8)].filter(Boolean).join(' · ');
  function showDownloadNotice(message,error=false){
    notice.textContent=message;
    notice.setAttribute('data-error',String(error));
  }
  function savedProfileText(){
    if(!profile)return null;
    const i=Number(slot.value),rows=profile.pages[i],r=data.devices[profile.key];
    return ['Profile and Hardware Readings','=============================','',
      r.name,'0x'+profile.key+'  /  '+parseInt(profile.key,16)+'  /  '+r.role,
      'Saved Synapse profile · '+(i+1),'',
      ...(rows.length?rows.map(([key,value])=>key.padEnd(29)+'  '+value):['No recognized settings in this profile.']),
      '','Saved settings can differ from the device. Wireless values apply only as labeled in the export.',
      'No hardware reading available',''].join('\r\n');
  }
  // Only the last stored entry can change. The first three compressed entries stay intact.
  async function fillProfile(blob,text){
    const bytes=new Uint8Array(await blob.arrayBuffer()),view=new DataView(bytes.buffer);
    const u16=p=>view.getUint16(p,true),u32=p=>view.getUint32(p,true),put=(p,v)=>view.setUint32(p,v,true);
    const end=bytes.length-22,start=u32(end+16);
    if(u32(end)!==0x06054b50||u16(end+10)!==4||u16(end+20)||start+u32(end+12)!==end)throw Error();
    let entry=start;
    for(let n=0;n<4;n++){
      if(u32(entry)!==0x02014b50)throw Error();
      const next=entry+46+u16(entry+28)+u16(entry+30)+u16(entry+32);
      if(n===3){if(next!==end)throw Error();break;}
      entry=next;
    }
    const local=u32(entry+42),first=local+30+u16(local+26)+u16(local+28);
    const name=(at,n)=>new TextDecoder().decode(bytes.subarray(at,at+n));
    if(u32(local)!==0x04034b50||u16(local+6)||u16(local+8)||u16(entry+10)||
       first+u32(local+18)!==start||u32(local+18)!==u32(entry+20)||
       name(local+30,u16(local+26))!=='Device_Details_Profile.txt'||
       name(entry+46,u16(entry+28))!=='Device_Details_Profile.txt')throw Error();
    const payload=new TextEncoder().encode(text);
    let crc=0xffffffff;
    for(const byte of payload){
      crc^=byte;
      for(let n=0;n<8;n++)crc=(crc>>>1)^((crc&1)?0xedb88320:0);
    }
    for(const pos of [local+14,entry+16]){
      put(pos,~crc);put(pos+4,payload.length);put(pos+8,payload.length);
    }
    put(end+16,first+payload.length);
    return new Blob([bytes.subarray(0,first),payload,bytes.subarray(start)],{type:'application/zip'});
  }

  download.addEventListener('click',async()=>{
    if(exportRequest||!panel.open||!data||leaving)return;
    const request=exportRequest=new AbortController(),timer=setTimeout(()=>request.abort(),45000);
    const profileText=savedProfileText(),at=generation,selectedSlot=slot.value;
    download.disabled=true;showDownloadNotice('Preparing four TXT files…');
    try{
      const response=await protectedFetch(filter.value==='server'?'/data-farm-resources.zip':'/data-farm-catalog.zip',{signal:request.signal});
      if(request!==exportRequest||leaving||!panel.open)return;
      if(response.status===404){showDownloadNotice('No public resource URLs are available yet. Retry after Synapse requests resources.',true);return;}
      if(response.status===429){showDownloadNotice('Another export is running. Try again in a moment.',true);return;}
      if(!response.ok||response.headers.get('Content-Type')!=='application/zip')throw Error();
      let body=await response.blob();
      if(profileText!==null)body=await fillProfile(body,profileText);
      if(at!==generation||slot.value!==selectedSlot){
        if(panel.open&&!leaving&&request===exportRequest)showDownloadNotice('Profile changed. Select Download TXT Resources again.',true);
        return;
      }
      if(request!==exportRequest||leaving||!panel.open)return;
      if(!body.size)throw Error();
      const link=document.createElement('a'),url=URL.createObjectURL(body);
      try{
        link.href=url;link.download='Razer-TXT-Resources.zip';
        panel.append(link);link.click();
        showDownloadNotice('Download started · Four TXT files, including Server-observed models.txt and Device_Details_Profile.txt');
      }finally{link.remove();setTimeout(()=>URL.revokeObjectURL(url),30000);}
    }catch{if(request===exportRequest&&panel.open&&!leaving)showDownloadNotice('Export unavailable. Check the server lists and retry.',true);}
    finally{clearTimeout(timer);if(request===exportRequest){exportRequest=null;download.disabled=false;}}
  });
  function detail(tag,text,kind=''){
    const item=node(tag,kind,text);
    const key=tag==='code'&&data?.resource_links?.[text];
    if(!key||!/^[a-f0-9]{64}$/.test(key))return item;
    const link=node('a','di-file-link');
    link.href='/data-farm/file/'+key;
    link.target='_blank';link.rel='noopener';link.referrerPolicy='same-origin';
    link.title='Open from Docker';
    link.append(item);
    return link;
  }
  function action(title,click){
    const el=detail('button',title,'di-link');
    el.type='button';el.addEventListener('click',click);return el;
  }
  const picker=id('profileSource'),openProfile=id('profileOpen'),slot=id('profileSlot');
  const bar=id('profileBar'),status=id('profileState');
  let profile=null,generation=0;
  function clearSaved(){
    generation++;profile=null;picker.value='';slot.replaceChildren();slot.hidden=true;
    status.textContent='';bar.hidden=true;
  }
  function message(text,error=false){
    bar.hidden=false;status.textContent=text;status.dataset.error=String(error);
  }
  const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
  function projectProfile(entry,pid){
    if(!object(entry)||typeof entry.payload!=='string'||!entry.payload.length||entry.payload.length>4194304)throw Error();
    const bytes=Uint8Array.from(atob(entry.payload),ch=>ch.charCodeAt(0));
    const obj=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
    if(!object(obj)||('productId' in obj&&obj.productId!==pid)||('vendorId' in obj&&obj.vendorId!==0x1532))throw Error();
    // Only copy recognized numeric values and booleans from the export.
    const rows=[];
    function number(name,value,min,max,unit=''){
      if(value===undefined)return;
      if(!Number.isInteger(value)||value<min||value>max)throw Error();
      rows.push([name,integer(value)+unit]);
    }
    function flag(name,value){
      if(value===undefined)return;
      if(typeof value!=='boolean')throw Error();
      rows.push([name,value?'On':'Off']);
    }
    number(obj.pollingRateWireless===undefined?'Polling':'Wired polling',obj.pollingRate,1,100000,' Hz');
    number('Wireless polling',obj.pollingRateWireless,1,100000,' Hz');
    number('DPI X',obj.dpi?.x,1,100000);
    number('DPI Y',obj.dpi?.y,1,100000);
    flag('Lighting',obj.brightness?.isEnabled);
    number('Brightness',obj.brightness?.value,0,100,'%');
    flag('Idle light shutoff',obj.switchOffLighting?.isIdleEnabled);
    if(obj.switchOffLighting?.isIdleEnabled===true)number('Lighting delay',obj.switchOffLighting.idleMinutes,0,1440,' min');
    flag('Smart-Reel',obj.scrollWheel?.smartReelEnabled);
    flag('Scroll acceleration',obj.scrollWheel?.accelerationEnabled);
    number('Quick effect ID',obj.quickEffects?.selectedEffectId,0,65535);
    return rows;
  }
  function parseExport(text){
    const source=JSON.parse(text);
    if(!object(source)||!Number.isInteger(source.productId)||source.productId<1||source.productId>65535||
        ('vendorId' in source&&source.vendorId!==0x1532)||!Array.isArray(source.profiles)||
        !source.profiles.length||source.profiles.length>64)throw Error();
    const key=source.productId.toString(16).padStart(4,'0').toUpperCase();
    if(!Object.hasOwn(data.devices,key)||data.devices[key].role==='Model'&&data.devices[key].name==='Unlisted Razer model')throw Error();
    const pages=source.profiles.map(entry=>projectProfile(entry,source.productId));
    return {key,pages};
  }
  function choose(){if(data&&panel.open)picker.click();}
  openProfile.addEventListener('click',choose);
  function forget(){
    clearSaved();query.value='';render();
  }
  id('profileClear').addEventListener('click',forget);
  slot.addEventListener('change',()=>{if(profile)jump('','profile');});
  picker.addEventListener('change',async()=>{
    const file=picker.files?.[0];
    if(!file||!panel.open||!data)return;
    clearSaved();const token=generation;
    jump('','profile');message('Reading this file in your browser…');
    try{
      if(!/\.synapse4$/i.test(file.name)||file.size<2||file.size>8388608)throw Error();
      const bytes=await file.arrayBuffer();
      if(token!==generation||!panel.open||!data||leaving)return;
      const value=parseExport(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
      profile=value;
      value.pages.forEach((_,i)=>{
        const option=detail('option','Profile '+(i+1));option.value=String(i);slot.append(option);
      });
      slot.hidden=value.pages.length===1;slot.value='0';
      message('Local file · '+data.devices[value.key].name+' · Kept in this window until cleared or closed');
      jump('','profile');
    }catch{
      if(token!==generation||!panel.open||leaving)return;
      clearSaved();message('Unable to read this file. Choose a Synapse 4 export for a listed product, up to 8 MiB.',true);
      jump('','profile');
    }
  });
  function readings(key){
    const area=node('div','di-profile');
    area.append(detail('h4','Profile and Hardware Readings'));
    if(profile&&key===profile.key){
      const rows=profile.pages[Number(slot.value)];
      area.append(detail('span','Saved Synapse profile · '+(Number(slot.value)+1),'di-kicker'));
      if(rows.length){
        const table=node('dl','di-features');
        for(const [label,value] of rows)table.append(detail('dt',label),detail('dd',value));
        area.append(table);
      }else area.append(detail('p','No recognized settings in this profile.','di-meta'));
      area.append(detail('p','Saved settings can differ from the device. Wireless values apply only as labeled in the export.','di-meta'));
    }else{
      area.append(detail('p','Choose a .synapse4 file to see its saved settings here. Your browser reads it locally.','di-meta'));
      if(profile)area.append(action('View open profile · '+data.devices[profile.key].name,()=>jump('','profile')));
      else area.append(action('Open .synapse4 file',choose));
    }
    area.append(detail('p','No hardware reading available','di-meta'));
    return area;
  }
  window.addEventListener('pagehide',()=>{clearSaved();card.replaceChildren();if(panel.open)panel.close();});
  function jump(key,view='all'){
    if(currentKey&&filter.value!=='profile'&&view!=='profile'){
      const expanded=Array.from(card.querySelectorAll('details'),part=>part.open);
      const focused=Array.from(card.querySelectorAll('button')).indexOf(document.activeElement);
      trail.push([filter.value,query.value,currentKey,list.scrollTop,card.scrollTop,expanded,focused]);
      if(trail.length>12)trail.shift();
    }
    // A related-ID button always identifies a specific hexadecimal connection.
    query.value=view==='all'&&/^\d{4}$/.test(key)?'0x'+key:key;
    filter.value=view;render();
  }
  function previous(){
    if(!trail.length)return;
    const [view,q,k,y,z,expanded,focused]=trail.pop();
    query.value=q;filter.value=view;render(k);
    if(currentKey===k){
      card.querySelectorAll('details').forEach((part,i)=>{part.open=!!expanded[i];});
      card.querySelectorAll('button')[focused]?.focus({preventScroll:true});
    }
    list.scrollTop=y;card.scrollTop=z;
  }
  function fileDetails(parent,hash,open=false){
    const r=data.files[hash],box=node('details');
    box.open=open;
    box.append(detail('summary',r.names.join(' / ')||hash.slice(0,16)),
      detail('div',[labels[r.kind],r.bytes?integer(r.bytes)+' bytes':'',r.versions.join(' / ')].filter(Boolean).join(' · '),'di-meta'));
    if(r.association)box.append(detail('p',r.association,'di-note'));
    const states={indexed:'Matching digest in a server index',unlisted:'No entry for the recorded URLs',different:'Server index has a different revision',no_url:'Original URL unavailable'};
    if(r.delivery_urls?.length)box.append(detail('p','Served resource · Available from Docker at the original URL'+(r.delivery_urls.length===1?'':'s'),'di-note'));
    else if(r.preserved)box.append(detail('p',r.local_state==='indexed'?'Stored resource · Also indexed by Docker':'Stored resource · No active route for this revision','di-note'));
    else box.append(detail('div',states[r.local_state]||'Local index unavailable','di-meta'));
    if(r.kind==='quarantine'||r.kind==='historical'||r.kind==='unresolved')box.append(detail('p','Review only · excluded from automatic import.','di-note'));
    if(r.family==='firmware')box.append(detail('p','Updater reference only. Verify model and prerequisites before use.','di-meta'));
    if(r.family!=='manifest')box.append(detail('div','Publisher signature unverified','di-meta'));
    if(held(r))box.append(action('Unconfirmed device references',()=>jump('','unconfirmed')));
    if(r.role_review)box.append(detail('p','Check the exact connection before use. Bluetooth entries exist, but the product reference alone cannot identify the connection.','di-note'));
    if(r.directory){
      const d=r.directory,view=node('details');
      const total=Object.values(d.selected).reduce((sum,n)=>sum+n,0);
      const repeated=d.repeated||0,unique=total-repeated;
      view.append(detail('summary','Package contents · '+integer(d.entries)+' entries'),
        detail('div',d.format==='PE/Nsis'?'Windows installer · NSIS':d.format,'di-meta'));
      const types=Object.entries(d.selected).map(([ext,n])=>integer(n)+' '+ext.toUpperCase());
      view.append(detail('p',types.join(' · '),'di-meta'));
      const summary=integer(unique)+(unique===1?' distinct path':' distinct paths')+
        (repeated?' · '+integer(repeated)+(repeated===1?' repeated entry':' repeated entries'):'')+
        (total===d.entries?'':' in the file types shown');
      view.append(detail('p',summary,'di-meta'));
      for(const inner of r.nested||[]){
        view.append(detail('h4','Nested installer'),detail('code',inner.name),
          detail('p',inner.format+' · '+integer(inner.size)+' bytes · '+integer(inner.entries)+' entries','di-meta'),
          detail('div','INF '+inner.inf+' · CAT '+inner.cat+' · SYS '+inner.sys,'di-meta'),detail('code',inner.sha256));
      }
      box.append(view);
    }
    if(r.collision){
      const related=files.filter(([h,f])=>h!==hash&&f.names.some(n=>r.names.some(k=>k.toLowerCase()===n.toLowerCase())));
      box.append(detail('p','Several contents share this name. Compare hashes before use.','di-note'));
      if(related.length){
        const revisions=node('details');
        revisions.append(detail('summary','Other records with this name · '+integer(related.length)));
        for(const [id,rev] of related)revisions.append(action([rev.products.join(' / '),rev.versions.join(' / '),id.slice(0,12)].filter(Boolean).join(' · '),()=>jump(id,'files')));
        box.append(revisions);
      }
    }
    if(r.declarations?.length||r.declared_in?.length){
      const forward=!!r.declarations,refs=forward?r.declarations:r.declared_in;
      const links=node('details');
      links.append(detail('summary',(forward?'Declared packages':'Manifest declarations')+' · '+integer(refs.length)));
      for(const item of refs){
        const [i,b,j,field,v]=item,a=forward?hash:i,d=forward?b:hash,source=forward?i:b;
        const target=forward?d:a;
        links.append(action(fileLabel(target,data.files[target]),()=>jump(target,'files')),
          detail('span',field+' · '+v+' · '+labels[data.files[d].kind],'di-meta'),
          detail('code',data.files[a].urls[source]),detail('code',data.files[d].urls[j]));
      }
      box.append(links);
    }
    if(r.declared.length)box.append(detail('p','Declared versions · '+r.declared.join(' / '),'di-meta'));
    box.append(detail('small',r.kind==='unresolved'?'Expected SHA-256':'SHA-256'),detail('code',hash));
    if(r.expected)box.append(detail('small','Original expected SHA-256'),detail('code',r.expected));
    if(r.referenced_by?.length)box.append(detail('p','Other product references · '+r.referenced_by.join(' / ')+' · No driver match established by those references.','di-meta'));
    if(r.products.length){
      box.append(detail('h4',r.family==='driver'?'Associated device IDs':'Declaring or associated products'));
      for(const p of r.products)box.append(data.devices[p]?action(p+' · '+data.devices[p].name,()=>jump(p)):detail('span',p+' '));
    }
    for(const [title,values] of [['Original locations',r.urls],['Declarations',r.sources]]){
      if(values.length)box.append(detail('h4',title));
      for(const u of values){
        box.append(r.kind==='quarantine'?node('code','',u):detail('code',u));
        if(title==='Original locations'&&r.delivery_urls?.includes(u))box.append(detail('span','Served by Docker','di-meta'));
        const row=title==='Original locations'?r.locations?.find(x=>x.url===u):null;
        if(!row)continue;
        for(const e of row.entries){
          box.append(detail('div',e.store+' index · '+(e.match?'matching digest':'different content')+' · '+integer(e.bytes)+' bytes','di-meta'));
          if(!e.match)box.append(detail('code',e.sha256));
        }
        if(row.failures!==undefined)box.append(detail('p','Recovery history · '+row.retry_history+' · '+row.failures+' failed · '+row.reason,'di-note'));
      }
    }
    parent.append(box);
  }
  function tabs(v){
    const stats=data.meta;
    nav.replaceChildren();
    if(trail.length)nav.append(action('‹ Back',previous));
    const active=grouped.includes(v)?'models':fileViews.includes(v)||v==='urls'?'discovery':['server','discovery'].includes(v)?v:'all';
    for(const [key,title,n] of [['models','All devices',stats.models],['all','Connections',stats.connections],
          ['server','Server-observed',data.server_models===null?null:Object.keys(data.server_models||{}).length],
          ['discovery','Discovery',null]]){
      const b=action(title,()=>{trail=[];currentKey='';jump('',key);});
      b.setAttribute('aria-pressed',String(key===active));
      if(n!==null)b.append(detail('small',integer(n)));
      nav.append(b);
    }
  }
const engineRoot='C:\\Program Files\\Razer\\RazerAppEngine\\app-4.0.896\\';
  function guideRow(cell,key,url){
    if(!url)return;
    const text=node('code','',url);
    if(!data.guide_ids?.includes(key)){cell.append(text);return;}
    if(!data.guide_fetch&&!data.saved_guides.includes(url)){
      cell.append(text,detail('span','Not saved yet','di-meta'));
      return;
    }
    const link=detail('a','');
    link.href=url;
    link.target='_blank';link.rel='noopener';link.referrerPolicy='no-referrer';
    link.append(text);
    cell.append(link);
  }

  function references(key,r){
    const entries=[...(r.connection_info||[])];
    if(data.comparison?.local_only.includes(key))entries.push(['Catalog','Docker only']);
    for(const [alias,role] of Object.entries(r.usb_search||{}))entries.push(['USB search only','0x'+alias+' · '+role]);
    const renderRows=(rows,title,held)=>{
      const section=node('section',held?'di-review':'');
      section.append(detail('h4',title));
      const dl=node('dl','di-features di-sources');
      for(const [label,value] of rows){
        const dd=detail('dd',value);
        if(value.startsWith('https://'))dd.dir='ltr';
        dl.append(detail('dt',label),dd);
      }
      section.append(dl);
      if(!held&&r.article){
        const a=detail('a','Support article','di-link');
        a.href=r.article;a.rel='noopener noreferrer';a.target='_blank';section.append(a);
      }
      card.append(section);
    };
    if(entries.length)renderRows(entries,'Connection details',false);
    if(r.unconfirmed?.length)renderRows(r.unconfirmed,'Unconfirmed device references',true);
  }

  let checking=null;
  function firmware(model,box){
    const row=data.firmware?.[model];
    if(!row||row.pid!==model)return;
    if(!box){
      box=node('section','di-profile di-firmware');
      card.append(box);
    }
    box.replaceChildren(detail('h4','Firmware'));
    const lines=node('div');
    lines.setAttribute('aria-live','polite');
    box.append(lines);
    const links=new Set();
    function listing(info,caption,when){
      if(!info)return;
      lines.append(detail('span',caption+(when?' · '+when:''),'di-meta'));
      if(info.status==='absent'){
        lines.append(detail('div','No firmware listed in this manifest.'));
        return;
      }
      const valid=v=>typeof v==='string'&&/^\d{1,6}(?:\.\d{1,6}){1,5}$/.test(v);
      const values=node('dl','di-features');
      const field=(label,value)=>values.append(detail('dt',label),detail('dd',value));
      if(valid(info.versionDevice))field('Device',info.versionDevice);
      if(valid(info.versionDongle))field('Receiver',info.versionDongle);
      if(!valid(info.versionDevice)&&!valid(info.versionDongle)&&valid(info.version))field('Listed version',info.version);
      if(info.severity)field('Severity',info.severity);
      if(info.requiredConnectedDevices?.length){
        const ids=info.requiredConnectedDevices.map(n=>{
          const key=Number(n).toString(16).toUpperCase().padStart(4,'0');
          return (data.devices[key]?.name?data.devices[key].name+' · ':'')+'0x'+key+' ('+n+')';
        });
        field('Requires',ids.join(', '));
      }
      lines.append(values);
      if(data.firmware_checks&&/^https:\/\/rzr\.to\/[A-Za-z0-9_-]{1,64}$/.test(info.guide||'')&&!links.has(info.guide)){
        links.add(info.guide);
        const a=detail('a','Razer firmware guide ↗','di-link');
        a.href=info.guide;a.target='_blank';a.rel='noopener noreferrer';lines.append(a);
      }
    }
    listing(row.online,'Last successful check',row.checked);
    if(!row.online||JSON.stringify(row.local)!==JSON.stringify(row.online))listing(row.local,'Saved manifest');
    else lines.append(detail('span','Matches the saved manifest','di-meta'));
    if(row.localUnavailable)lines.append(detail('span','Saved manifest unavailable','di-meta'));
    else if(!row.local&&!row.online)lines.append(detail('span','No firmware listing saved','di-meta'));
    if(row.failed)lines.append(detail('p','Last check failed · '+row.failed,'di-note'));
    if(!data.firmware_checks)return;
    const state=detail('span','','di-meta');
    state.setAttribute('role','status');
    const button=action('Check firmware',async()=>{
      if(checking){state.textContent='A check is in progress.';return;}
      const view=data,request=checking=new AbortController();
      const timer=setTimeout(()=>request.abort(),18000);
      button.disabled=true;state.textContent='Checking…';
      try{
        const response=await protectedFetch('/data-farm-firmware',{method:'POST',signal:request.signal,
          headers:{'Content-Type':'application/json'},body:JSON.stringify({model})});
        if(response.status===409){state.textContent='A check is in progress.';return;}
        if(!response.ok)throw Error();
        const value=await response.json();
        if(view!==data||request!==checking||!panel.open||leaving||value.pid!==model)return;
        view.firmware[model]={pid:model,local:row.local,localUnavailable:row.localUnavailable,...value};
        const visible=card.querySelector('.di-firmware');
        if(visible&&data.devices[currentKey]?.model===model)firmware(model,visible);
      }catch{if(!request.signal.aborted||panel.open)state.textContent='Check unavailable. Try again later.';}
      finally{clearTimeout(timer);button.disabled=false;if(checking===request)checking=null;}
    });
    button.title='Check the public middleware manifest. Repeat checks within 30 seconds reuse the last result.';
    box.append(button,detail('span','Sends model '+parseInt(model,16)+' to Razer. No firmware is installed.','di-meta'),state);
  }

  function overview(){
    const c=data.discovery,m=data.meta;
    const groups=[
      ['inventory','Hardware & manifests',integer(c.hardware_ids.length)+' identifiers · '+integer(c.unique_manifests)+' unique manifests'],
      ['drivers','Windows drivers',integer(m.packages)+' packages · '+integer(m.inf)+' INF entries'],
      ['features','Lighting, polling & power',integer(m.grids)+' lighting grids · Chroma definitions'],
      ['software','Firmware & libraries','Updater SDKs · Middleware · Native libraries'],
      ['archive','Binary archive',integer(Object.keys(c.binary_urls).length)+' URLs · '+integer(c.preserved_binaries)+' preserved binaries'],
      ['engine','RazerAppEngine',integer(c.engine.javascript)+' JavaScript files · '+integer(c.engine.source_maps)+' source maps']
    ];
    return groups.map(([k,title,desc])=>[k,{title,desc}]);
  }
  function discover(key,r){
    const c=data.discovery,m=data.meta,e=c.engine;
    card.append(detail('span','DISCOVERY  /  EXTRACTION','di-kicker'),detail('h3',r.title));
    const note=t=>card.append(detail('p',t,'di-intro'));
    function row(name,v,n){
      if(n===undefined)n=files.filter(([,f])=>inArchive(v,f)).length;
      const b=action(name,()=>jump('',v));b.className='di-entry';b.append(detail('b',integer(n)+'  ›'));card.append(b);
    }
    if(key==='inventory'){
      note('Select a row to browse the records. Models can use several connection IDs. Search includes '+integer(c.alternate_names)+' additional edition and bundle names.');
      if(data.comparison){
        const info=data.comparison;
        for(const [name,view] of [['Connection details','capabilities'],['Device guides','manuals'],['Firmware references','articles'],['Unconfirmed device references','unconfirmed']]){
          const button=action(name,()=>jump('',view));button.className='di-entry';card.append(button);
        }
        card.append(detail('h4','Unconfirmed device references'));
        for(const [name,count] of [['Guide edition',info.editions],['Firmware',info.firmware],['Ambiguous model match',info.ambiguous],['Still-image reference',info.static_images],['Model panels',info.panel_reviews]]){
          const line=node('div','di-entry');
          const value=name==='Still-image reference'?integer(count)+' · '+integer(info.static_models)+' models':integer(count);
          line.append(detail('span',name),detail('b',value));card.append(line);
        }
      }
      row('Documented hardware identifiers','hardware',c.hardware_ids.length);
      row('Confirmed product directories','directories',c.directories.length);
      row('Models with archive records','withrecords',c.models_with_records);
      row('Models without archive records','withoutrecords',m.models-c.models_with_records);
      card.append(detail('h4','Original hardware manifests'));
      note(integer(c.original_manifests)+' files across '+integer(c.manifest_urls)+' recorded URLs. Copies with the same SHA-256 share one record. Every recorded URL stays visible.');
      row('Unique manifest contents','manifest',c.unique_manifests);
      row('Middleware manifests','mwmanifest');row('UI manifests','uimanifest');row('Installer manifests','installers');
      note(integer(c.declarations)+' package declarations link individual manifest fields to the expected file and version. Installer manifests also appear under their UI or middleware category.');
    }else if(key==='drivers'){
      note(integer(m.model_fields)+' Windows model fields from '+integer(m.inf)+' INF entries. Select an ID to see the hardware string, version, file and line number. Multiple packages may cover the same ID.');
      row('Original driver packages','driverfiles',m.packages);
      row('IDs with exact Windows evidence','drivers',m.driver_ids);
      row('IDs with multiple driver packages','versions',c.versions);
      for(const [bus,title,v] of [['USB','USB','usb'],['BTHLEDEVICE','Bluetooth LE','bt'],['HID','HID','hid']])row(title+' identifiers',v,c.buses[bus]);
      note('The version list includes older declarations. It does not identify the driver installed on a PC. A manufacturer checksum and a Windows publisher signature are separate checks.');
    }else if(key==='features'){
      note('Feature counts are per connection. Select a model to see its specific settings and linked connection IDs.');
      row('Lighting & Chroma','lighting',m.feature_counts.lighting);
      row('Polling rate','polling',m.feature_counts.polling);
      row('Power and battery','power',m.feature_counts.power);
      row('IDs with recorded lighting URLs','lights',connections.filter(([,d])=>lightingRefs(d)).length);
      row('Connections with verified local lighting','local',connections.filter(([,d])=>d.lighting_manifests?.length).length);
      note('Lighting grids, edition IDs and profiles describe different things. The local scan verifies the file before reading a grid. A saved profile provides settings only.');
    }else if(key==='software'){
      note('Firmware and library records retain their declared versions and hashes. Historical firmware identified by filename needs a separate compatibility check.');
      row('Firmware updaters','firmware');row('Historical firmware records','historical');
      row('Middleware and THX','middleware');row('Native DLL records','libraries');row('Shared and other records','otherfiles');
      card.append(detail('h4','Firmware updater SDKs'));
      note('Recorded request paths. These paths alone do not verify the contents of the libraries.');
      for(const path of c.updater_sdk)card.append(detail('code',path));
    }else if(key==='archive'){
      note('These are extraction totals. Local storage status appears on each file. A URL can have multiple revisions, and a file can have several URLs.');
      row('Unique binary download URLs','urls',Object.keys(c.binary_urls).length);
      row('Preserved binaries','binaries',c.preserved_binaries);
      row('Manufacturer checksum matches','verified',c.sha256_matched+c.md5_matched);
      note(integer(c.sha256_matched)+' SHA-256 matches and '+integer(c.md5_matched)+' application MD5 matches. The preserved total also includes historical firmware and quarantined variants.');
      row('Held for review','held');
      row('Quarantined variants','quarantine');row('Unresolved originals','unresolved');
      row('All file identities','files',files.length);
      if(Number.isInteger(data.delivery_count))row('Served device resources','delivery',data.delivery_count);
      if(Number.isInteger(data.preserved_count))row('Stored device resources','preserved',data.preserved_count);
    }else{
      note(integer(e.javascript)+' JavaScript files and '+integer(e.source_maps)+' source maps were indexed in RazerAppEngine.');
      card.append(detail('h4','RazerAppEngine.exe'),detail('code',engineRoot+'RazerAppEngine.exe'));
      const src=node('details');
      src.append(detail('summary','Installer files'),detail('code','RazerAppEngineSetup-v4.0.896.exe'),
        detail('code','RazerAppEngineUpgradeSetup-Internal-v.exe'),detail('code','win-unpacked\\resources\\app.asar'));
      card.append(src);
      for(const [title,paths] of Object.entries(e.examples)){
        card.append(detail('h4',title));
        for(const p of paths)card.append(detail('code',p));
      }
    }
  }
  function lightingRefs(r){
    return r.lighting_manifests?.length||r.manifest_references?.some(u=>u.includes('DeviceManifest_'));
  }
  function inArchive(v,r){
    switch(v){
      case 'driverfiles':return r.family==='driver'&&r.kind==='manufacturer';
      case 'binaries':return !['manifest','unresolved'].includes(r.kind);
      case 'verified':return ['application','manufacturer'].includes(r.kind);
      case 'installers':return r.kind==='manifest'&&r.urls.some(u=>u.endsWith('/installer-manifest.json'));
      case 'mwmanifest':return r.kind==='manifest'&&r.urls.some(u=>u.includes('/mw/'));
      case 'uimanifest':return r.kind==='manifest'&&r.urls.some(u=>u.includes('/ui/'));
      case 'libraries':return r.names.some(n=>n.toLowerCase().endsWith('.dll'));
      case 'otherfiles':return !r.products.length||r.family==='other';
      case 'delivery':return r.delivery_urls?.length;
      case 'preserved':return r.preserved;
      case 'held':return held(r);
      case 'collision':return r.collision;
      case 'nested':return r.nested?.length;
      case 'retry':return r.locations?.some(x=>x.failures!==undefined);
      default:return ['files','all','models'].includes(v)||r.kind===v||r.local_state===v||r.family===v;
    }
  }
  function markObserved(parent,key,r){
    if(!seen(key)&&!(grouped.includes(filter.value)&&r.connections?.some(k=>seen(k))))return;
    const icon=node('img','di-sneki');
    icon.src='/razer-sneki-browser.gif';
    icon.title='Server-observed model';icon.alt='Server-observed model';
    parent.append(icon);
  }
  function activity(key){
    const served=servedDay(key),box=node('div','di-summary');
    box.append(detail('b','Seen by this server'));
    if(served)box.append(detail('span','Last resource served · '+served));
    card.append(box);
  }
  function coverage(key,r){
    const hashes=r.model_records||[],direct=new Set(r.direct_records||[]);
    const entries=hashes.map(h=>[h,data.files[h]]).sort(([h,f],[i,g])=>Number(direct.has(i))-Number(direct.has(h))||
      alpha.compare(f.names.join(),g.names.join())||alpha.compare(version(g),version(f))||h.localeCompare(i));
    const box=node('div','di-coverage'),refs=entries.map(([,f])=>f);
    const served=refs.filter(f=>f.delivery_urls?.length).length,holds=refs.filter(held).length;
    const matched=refs.filter(f=>f.local_state==='indexed').length;
    const stored=refs.filter(f=>f.local_state==='indexed'||f.preserved).length;
    box.append(detail('h4','Resource coverage'));
    if(refs.length){
      if(data.archive_summary&&Number.isInteger(data.preserved_count)){
        box.append(detail('div',integer(stored)+' of '+integer(refs.length)+' stored on this server','di-kicker'));
        const meter=node('progress');meter.setAttribute('aria-label','Recorded local copies');meter.max=refs.length;meter.value=stored;box.append(meter);
      }else box.append(detail('div',integer(refs.length)+' references · Local status incomplete','di-kicker'));
      box.append(detail('div','Indexed · '+(data.archive_summary?integer(matched):'—')+'   /   Served from archive · '+(Number.isInteger(data.delivery_count)?integer(served):'—')+'   /   Held for review · '+integer(holds),'di-meta'));
      box.append(detail('p','Includes related connections and versions. Eligible resources are served at their original URLs.','di-meta'));
    }else box.append(detail('p','Catalog information only. No original file is linked to this model.','di-meta'));
    const links=[...new Set((r.connections||[key]).flatMap(p=>data.devices[p]?.manifest_references||[]))];
    const related=(r.references||[]).map(h=>[h,data.files[h]]);
    for(const [title,group] of [['Manifests',entries.filter(([,f])=>f.family==='manifest')],
      ['Driver files',entries.filter(([,f])=>f.family==='driver')],
      ['Other records',entries.filter(([,f])=>!['manifest','driver'].includes(f.family))],
      ['Other product references',related]]){
      const fileGroup=title==='Manifests'||title==='Driver files';
      if(!group.length){
        if(fileGroup)box.append(detail('p',title+' · No archived record','di-meta'));
        continue;
      }
      const part=node('details');
      part.append(detail('summary',title+' · '+integer(group.length)));
      if(group===related)part.append(detail('p','Another product ID appears in a declaration. It does not establish compatibility.','di-meta'));
      for(const [h,f] of group){
        const scope=group===related?'Reference only':r.packages.includes(h)?'Exact INF match':direct.has(h)?'Associated ID':'Related connection';
        if(fileGroup){
          const link=action(fileLabel(h,f),()=>{
            jump(h,'files');
            nav.querySelector('button')?.focus({preventScroll:true});
          });
          link.dataset.record=h;
          part.append(link);
        }else fileDetails(part,h);
        part.append(detail('span',[scope,labels[f.kind],version(f),f.delivery_urls?.length?'Served resource':f.preserved?'Stored resource':''].filter(Boolean).join(' · '),'di-meta'));
      }
      box.append(part);
    }
    if(links.length){
      const extra=node('details');
      extra.append(detail('summary','Additional manifest URLs · '+integer(links.length)),detail('p','Recorded paths without a matching manifest record in the extraction. Availability can vary.','di-meta'));
      for(const url of links){
        extra.append(detail('code',url));
        const local=data.local_manifests?.[url];
        if(local)extra.append(detail('span','Offline · '+bytes(local.bytes)+' · SHA-256 '+local.sha256,'di-meta'));
      }
      box.append(extra);
    }
    card.append(box);
    return entries;
  }

  function show(key,record,button,file){
    currentKey=key;
    if(chosen)chosen.setAttribute('aria-pressed','false');
    chosen=button;
    button.setAttribute('aria-pressed','true');
    card.replaceChildren();card.scrollTop=0;
    if(filter.value==='discovery'){discover(key,record);return;}
    if(filter.value==='urls'){
      card.append(detail('span','BINARY URL','di-kicker'),detail('h3',key.split('/').at(-1)),detail('code',key));
      card.append(detail('p','Recorded source · File availability depends on the specific revision.','di-meta'));
      for(const h of record.hashes)fileDetails(card,h);
      return;
    }
    if(file){
      card.append(detail('span','ARCHIVE  /  '+labels[record.kind],'di-kicker'),detail('h3',record.names.join(' / ')||'File record'));
      const ids=connections.filter(([,d])=>d.packages.includes(key));
      for(const [pid,d] of ids)card.append(action(pid+' · '+d.name,()=>jump(pid)));
      fileDetails(card,key,true);
      return;
    }
    const r=record;
    markObserved(card,key,r);
    const label='0x'+key+'  /  '+parseInt(key,16);
    card.append(detail('span',filter.value==='server'?'MODEL ID   '+label:label+'  ·  '+r.role+'  ·  Model '+r.model,'di-kicker'),detail('h3',r.name));
    if(filter.value==='profile')card.append(readings(key));
    if(seen(key))activity(key);
    else if(filter.value==='models'&&(r.connections||[]).some(k=>seen(k))){
      for(const k of r.connections.filter(k=>seen(k)))card.append(action('Request history · 0x'+k,()=>jump('0x'+k,'server')));
    }
    if(r.alternate_names?.length){
      const names=node('details');
      names.open=!!query.value.trim()&&r.alternate_names.some(n=>n.toLowerCase().includes(query.value.trim().toLowerCase()));
      names.append(detail('summary','Other names for this ID · '+r.alternate_names.length));
      for(const name of r.alternate_names)names.append(detail('span',name,'di-meta'));
      card.append(names);
    }
    if(r.hardware_id)card.append(detail('span','Documented hardware ID'+(r.source_role?' · '+r.source_role:''),'di-meta'));
    if(r.directory)card.append(detail('code','/synapse/products/'+parseInt(key,16)+'/'));
    if(r.editions?.length)card.append(detail('span','Edition IDs · '+r.editions.join(' / '),'di-meta'));
    if(r.catalogs?.length)card.append(detail('div','Product catalogs · '+r.catalogs.join(' / '),'di-meta'));
    const peers=[...new Set([...(r.connections||[]),...r.related])].filter(p=>p!==key);
    if(peers.length){
      card.append(detail('h4','Catalog connections'));
      for(const p of [key,...peers]){
        const target=data.devices[p];
        const link=action('0x'+p+' · '+parseInt(p,16)+' · '+target.role+(target.model!==r.model?' · '+target.name:''),()=>jump(p));
        link.setAttribute('aria-pressed',String(p===key));card.append(link);
      }
    }
    const relatedFiles=coverage(key,r);
    references(key,r);
    firmware(r.model);
    if(r.note)card.append(detail('p',r.note,'di-note'));
    card.append(detail('h4','Documented features'));
    const specs=node('dl','di-features');
    for(const [name,value] of Object.entries(r.details||{})){
      if(name==='Guide')continue;
      const cell=node('dd');
      cell.append(detail('div',value));
      specs.append(detail('dt',name),cell);
    }
    const guide=node('dd','di-guide');
    guideRow(guide,key,r.details?.Guide);
    specs.append(detail('dt','Guide'),guide);
    for(const [name,label] of [['lighting','Lighting'],['polling','Polling'],['power','Power']]){
      const values=r.features[name],cell=node('dd');
      if(name==='lighting'&&r.non_chroma)cell.append(detail('div','Model listed as non-Chroma.'));
      if(!values.length&&!(name==='lighting'&&r.non_chroma))continue;
      for(const fact of values)cell.append(detail('div',fact));
      specs.append(detail('dt',label),cell);
    }
    card.append(specs);
    const siblings=peers.filter(p=>data.devices[p].model===r.model);
    const documented=siblings.filter(p=>Object.values(data.devices[p].features).some(l=>l.length)||data.devices[p].non_chroma);
    if(documented.length){
      const others=node('details');
      others.append(detail('summary','Features by related connection · '+documented.length));
      for(const k of documented){
        const alt=data.devices[k];
        others.append(action('0x'+k+' · '+alt.role,()=>jump(k)));
        if(alt.non_chroma)others.append(detail('p','Listed as non-Chroma','di-meta'));
        for(const [label,values] of Object.entries(alt.features))if(values.length)others.append(detail('p',label+' · '+values.join(' · '),'di-meta'));
      }
      card.append(others);
    }
    for(const item of r.lighting_manifests||[]){
      const panel=node('details');
      panel.append(detail('summary','Verified local lighting · '+item.summary),detail('code',item.url),
        detail('small','SHA-256'),detail('code',item.sha256));
      card.append(panel);
    }
    if(filter.value!=='profile')card.append(readings(key));
    if(r.matches.length||siblings.some(p=>data.devices[p].matches.length))card.append(detail('h4','Windows driver evidence'));
    if(r.matches.length){
      card.append(detail('div',r.packages.length+(r.packages.length===1?' package · ':' packages · ')+r.matches.length+' model entries · '+Array.from(new Set(r.matches.map(x=>x.bus))).join(' / '),'di-meta'));
      for(const h of [...r.packages].sort(byVersion)){
        fileDetails(card,h);
        const rows=r.matches.filter(m=>m.package===h);
        const section=node('details');section.open=r.packages.length===1;
        section.append(detail('summary','Hardware IDs and INF files ('+rows.length+')'));
        for(const m of rows){
          const line=node('div','di-cell');
          line.append(detail('code',m.id),detail('div',m.member+' · line '+m.line,'di-meta'),
            detail('div',[m.architecture,m.interface,m.section,m.version].filter(Boolean).join(' · '),'di-meta'),detail('div',[m.cat,m.sys].filter(Boolean).join(' · '),'di-meta'));
          if(m.companions?.length){
            const files=node('details');
            files.append(detail('summary','CAT and SYS paths'));
            for(const ref of m.companions){
              files.append(detail('code',ref.path));
              if(ref.origin)files.append(detail('span',ref.origin,'di-meta'));
            }
            line.append(files);
          }
          const digest=node('details');
          digest.append(detail('summary','INF SHA-256'),detail('code',m.sha256));line.append(digest);
          section.append(line);
        }
        card.append(section);
      }
    }
    for(const k of siblings){
      const alt=data.devices[k];
      if(alt.matches.length)card.append(action('0x'+k+' · '+alt.role+' · '+integer(alt.matches.length)+' INF entries',()=>jump(k)));
    }
    const linked=relatedFiles.filter(([h])=>!r.packages.includes(h));
    if(linked.length){
      const part=node('details');
      part.append(detail('summary','Related model records ('+linked.length+')'),detail('p','A product declaration alone does not establish a connection match.','di-meta'));
      for(const [h] of linked)fileDetails(part,h);
      card.append(part);
    }
  }
  function render(restore){

    if(!data)return;
    const q=query.value.toLowerCase().trim().replace(/(\d),(?=\d{3}\b)/g,'$1'),v=filter.value;
    tabs(v);
    if(!exportRequest)showDownloadNotice(scope());
    currentKey='';
    query.placeholder=v==='discovery'?'Search the full catalog':placeholder;
    // Keep partial identifiers as text, preserving leading zeros on every keystroke.
    const decimal=/^dec:\s*\d{0,5}$/.test(q),hex=/^0x[0-9a-f]{0,4}$/.test(q);
    const digits=/^\d{1,5}$/.test(q),mixed=/^[0-9a-f]{1,4}$/.test(q)&&/\d/.test(q);
    const idOnly=decimal||hex||digits||mixed||/^[a-f0-9]{4}$/.test(q);
    const part=hex?q.slice(2):decimal?q.slice(4).trim():q;
    const idRank=k=>{
      const asHex=k.toLowerCase(),asDec=String(parseInt(k,16));
      const h=!decimal&&asHex.startsWith(part),d=!hex&&(digits||decimal)&&asDec.startsWith(part);
      return (h&&asHex===part)||(d&&asDec===part)?0:h||d?1:2;
    };
    const usbMatch=r=>idOnly&&Object.keys(r.usb_search||{}).some(a=>idRank(a)===0);
    const fileMatches=files.filter(([h,r,search])=>idOnly?r.products.some(k=>idRank(k)<2):(!q||search.includes(q)));
    if(v==='driverfiles')fileMatches.sort(([a,r],[b,s])=>alpha.compare(r.products[0]||'',s.products[0]||'')||byVersion(a,b));
    const digests=new Set(fileMatches.map(entry=>entry[0]));
    let deviceMatches=connections.filter(([k,r,search])=>{
      if(idOnly?idRank(k)===2&&!usbMatch(r):q&&!search.includes(q)&&!(r.model_records||r.packages).some(h=>digests.has(h)))return false;
      return (v==='unconfirmed'&&r.unconfirmed?.length)||(v==='manuals'&&r.details?.Guide)||
        (v==='capabilities'&&(r.connection_info?.length||r.usb_search||r.unconfirmed?.length))||
        (v==='articles'&&(r.article||r.unconfirmed?.some(x=>x[0]==='Firmware')))||
        v==='all'||(v==='models'&&r.connections)||(v==='withrecords'&&r.model_records?.length)||(v==='withoutrecords'&&r.model_records?.length===0)||
        (v==='hardware'&&r.hardware_id)||(v==='directories'&&r.directory)||(v==='lights'&&lightingRefs(r))||
        (v==='versions'&&r.packages.length>1)||(v==='usb'&&r.matches.some(x=>x.bus==='USB'))||(v==='hid'&&r.matches.some(x=>x.bus==='HID'))||
        (v==='server'&&!!seen(k))||(v==='drivers'&&r.packages.length)||(v==='bt'&&r.matches.some(x=>x.bus==='BTHLEDEVICE'))||
        (v==='legacy'&&r.catalogs?.some(c=>['Synapse 2','Xbox headsets','Xbox devices','Windows 10'].includes(c)))||(v==='profile'&&profile?.key===k)||(v==='local'&&r.lighting_manifests?.length)||
        (['lighting','polling','power'].includes(v)&&r.features[v].length);
    });
    if(grouped.includes(v)){
      const groups=new Map();
      const rank=([k,r,search])=>(idOnly?idRank(k)*4:q&&!search.includes(q)?4:0)+(k===r.model?0:1);
      for(const row of deviceMatches){
        const k=row[1].model;
        if(!groups.has(k)||rank(row)<rank(groups.get(k)))groups.set(k,row);
      }
      deviceMatches=[...groups.values()].sort(compare);
    }
    if(v==='server')deviceMatches.sort(([a],[b])=>servedDay(b).localeCompare(servedDay(a))||a.localeCompare(b));
    if(idOnly){
      deviceMatches.sort(([a,r],[b,t])=>(usbMatch(r)?0:idRank(a))-(usbMatch(t)?0:idRank(b)));
      const best=r=>r.products.reduce((rank,k)=>Math.min(rank,idRank(k)),2);
      fileMatches.sort(([,a],[,b])=>best(a)-best(b));
    }
    const file=fileViews.includes(v)||(['models','all'].includes(v)&&q&&!idOnly&&!deviceMatches.length&&fileMatches.length);
    const results=v==='discovery'?overview():v==='urls'?urlRows.filter(([url,r])=>!q||(!idOnly&&url.toLowerCase().includes(q))||r.hashes.some(h=>digests.has(h))):
      file?fileMatches.filter(([,r])=>inArchive(v,r)):deviceMatches;
    const count=results.length;
    total.textContent=v==='discovery'?'Extraction & catalog · Select a category':
      v==='urls'?integer(count)+' of '+integer(urlRows.length)+' binary URLs':
      v==='server'?(data.server_models===null?'Server history unavailable':
      integer(count)+(count===1?' model':' models')+(idOnly?' · Matching model IDs':' · Latest deliveries first')):
      !file&&grouped.includes(v)?integer(count)+' of '+integer(data.meta.models)+' models · '+integer(data.meta.connections)+' connection IDs in catalog':
      integer(count)+' of '+integer(file?files.length:connections.length)+(file?' archive records':' connection IDs');
    chosen=null;list.replaceChildren();card.replaceChildren();list.scrollTop=0;
    if(v==='profile'&&!profile){
      total.textContent='Saved settings · Local to this window';
      list.append(detail('p','No saved profile open','di-profile'));
      card.append(readings(null));return;
    }
    if(!count&&v==='preserved'&&!q){
      card.append(detail('p',data.preserved_count===0?'No additional device resources are stored on this server.':'Archive status unavailable. Run verify on the Docker host.','di-meta'));return;
    }
    if(!count&&['indexed','different','unlisted','retry'].includes(v)&&!data.archive_summary){
      card.append(detail('p','Local index unavailable. Reopen this window once the server is ready.','di-meta'));return;
    }
    if(!count&&v==='server'&&!q){
      card.append(detail('p',data.server_models===null?'The request history could not be read. Reopen to retry.':'No device resources have been requested yet. Open Synapse and reopen this panel after it requests device files.','di-meta'),action('Browse all connections',()=>jump('')));return;
    }
    if(!count){
      card.append(detail('p',v==='local'&&!q?'No matching local lighting files were verified in this scan.':'No matches in this view.','di-meta'));
      if(q&&v!=='all')card.append(action('Search all connections',()=>{filter.value='all';render();}));
      card.append(action('Show all devices',()=>jump('')));return;
    }
    const batch=document.createDocumentFragment();
    let selected;
    for(const [key,r] of results){
      const button=node('button');
      button.type='button';button.setAttribute('aria-pressed','false');
      if(key===restore)selected=[key,r,button];
      if(v==='discovery'){
        button.append(detail('span',r.title,'di-name di-category'),detail('span',r.desc,'di-seen'));
      }else if(v==='urls'){
        button.append(detail('span',key.split('/')[2],'di-kicker'),detail('span',key.split('/').at(-1),'di-name'),
          detail('span',key.split('/').slice(3,-1).join('/'),'di-seen'));
      }else{
        if(!file)markObserved(button,key,r);
        const header=file?labels[r.kind]+' · '+key.slice(0,10):'0x'+key+' · '+parseInt(key,16)+(v==='server'?'':' · '+r.role);
        button.append(detail('span',header,'di-kicker'),detail('span',file?(r.names.join(' / ')||'Archive record'):r.name,'di-name'));
        const alias=q&&!file&&r.alternate_names?.find(n=>n.toLowerCase().includes(q));
        if(!file&&usbMatch(r))button.append(detail('span','USB search only','di-seen'));
        if(alias)button.append(detail('span',alias,'di-seen'));
        if(file)button.append(detail('span',[r.products.map(p=>data.devices[p]?.name||p).filter((v,i,a)=>a.indexOf(v)===i).join(' / '),version(r)].filter(Boolean).join(' · '),'di-seen'));
        else if(v==='server'){
          const date=servedDay(key);
          button.append(detail('span',date?'Served · '+date:'Seen by this server','di-seen'));
        }else if(grouped.includes(v)){
          const n=r.connections.length,a=r.model_records.length;
          button.append(detail('span',integer(n)+(n===1?' connection':' connections')+' · '+(a?integer(a)+(a===1?' record':' records'):'Catalog only')+
            (r.connections.some(k=>seen(k))?' · Server observed':''),'di-seen'));
        }
      }
      button.addEventListener('click',()=>show(key,r,button,file));
      batch.append(button);
    }
    list.append(batch);
    show(...(selected||[results[0][0],results[0][1],list.firstChild]),file);
  }
  id('deviceClose').addEventListener('click',()=>panel.close());
  panel.addEventListener('close',()=>{
    clearSaved();openProfile.disabled=true;
    if(controller)controller.abort();
    if(checking){checking.abort();checking=null;}
    if(exportRequest)exportRequest.abort();
    exportRequest=null;download.disabled=true;showDownloadNotice(explanation);
    controller=null;data=null;connections=[];files=[];chosen=null;
    nav.replaceChildren();list.replaceChildren();card.replaceChildren();query.value='';filter.value='models';trail=[];currentKey='';urlRows=[];
  });
  filter.addEventListener('change',()=>{trail=[];if(filter.value==='discovery')query.value='';render();});
  query.addEventListener('input',()=>{if(filter.value==='discovery'&&query.value)filter.value='models';render();});
  id('openDevices').addEventListener('click',async()=>{
    filter.value='models';download.disabled=true;panel.showModal();query.focus();total.textContent='Loading models…';
    const request=controller=new AbortController(),timer=setTimeout(()=>request.abort(),15000);
    try{
      const response=await protectedFetch('/data-farm-devices.json',{signal:request.signal});
      if(!response.ok)throw Error();
      const value=await response.json();
      if(request!==controller||!panel.open||leaving)return;
      data=value;openProfile.disabled=false;
      for(const k of Object.keys(data.server_models||{})){
        if(!data.devices[k])data.devices[k]={name:'Unlisted Razer model',model:k,role:'Model',manifest_references:data.unlisted_links?.[k]||[],related:[],packages:[],matches:[],features:{lighting:[],polling:[],power:[]},...data.supplements?.[k]};
      }
      download.disabled=false;
      urlRows=Object.entries(data.discovery.binary_urls).map(([u,hashes])=>[u,{hashes}]);
      connections=Object.entries(data.devices).sort(compare)
        .map(([k,r])=>[k,r,[k,r.name,r.role,r.note,r.source_role,r.article,...(r.connection_info||[]).flat(),...(r.unconfirmed||[]).flat(),...Object.entries(r.usb_search||{}).flat(),...Object.entries(r.details||{}).flat(),...(r.alternate_names||[]),...(r.manifest_references||[]),...(r.catalogs||[]),...Object.values(r.features).flat(),
          ...r.matches.flatMap(m=>[m.id,m.sha256,m.member,m.cat,m.sys,...(m.companions||[]).map(c=>c.path)]),...(r.lighting_manifests||[]).flatMap(m=>Object.values(m))].join(' ').toLowerCase().replace(/(\d),(?=\d{3}\b)/g,'$1')]);
      files=Object.entries(data.files).map(([k,r])=>[k,r,[k,...r.names,...r.sources,...r.urls,...r.products,...r.versions,...r.declared,...(r.nested||[]).flatMap(x=>[x.name,x.sha256]),r.family,...r.products.map(k=>data.devices[k]?.name||'')].join(' ').toLowerCase()])
        .sort(([a,r],[b,s])=>alpha.compare(r.names.join(),s.names.join())||alpha.compare(version(s),version(r))||a.localeCompare(b));
      render();
    }catch{if(request===controller&&panel.open)total.textContent='Device reference unavailable. Close and reopen to retry.';}
    finally{clearTimeout(timer);}
  });
}
'''
