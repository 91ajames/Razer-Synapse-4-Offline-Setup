"""Settings, client exports and the Docked release indicator."""
import hashlib
import http.client
import json
import os
import re
import ssl
import subprocess
import threading
import time

import bypass
import dns_lists

REPO = '91ajames/Razer-Synapse-4-Offline-Setup'
VERSION = (0,20,0,0)
_ASSET = re.compile(r'razer[-_ ]synapse[-_ ]?4[-_ ]docked[-_ ]v?(\d{1,5}(?:\.\d{1,5}){1,3})(?:[-_ ][\w.-]+)?\.zip',re.I)
_LOCK = threading.Lock()
_next_check = 0
_available = False


def newer(releases):
    if not isinstance(releases,list):
        raise ValueError('invalid release list')
    for release in releases:
        if not isinstance(release,dict) or release.get('draft') is not False or release.get('prerelease') is not False:
            continue
        for asset in release.get('assets',[]):
            if not isinstance(asset,dict) or asset.get('state') != 'uploaded':
                continue
            name=asset.get('name')
            match=isinstance(name,str) and _ASSET.fullmatch(name)
            if match:
                version=tuple(map(int,match[1].split('.')))
                if version+(0,)*(4-len(version))>VERSION:
                    return True
    return False


def check_release():
    global _available
    host='api.github.com'
    try:
        with bypass._dial_public(host) as peer:
            peer.settimeout(8)
            with ssl.create_default_context().wrap_socket(peer,server_hostname=host) as tls:
                tls.sendall((f'GET /repos/{REPO}/releases?per_page=30 HTTP/1.1\r\nHost: {host}\r\n'
                             'User-Agent: Razer-Synapse4-Docked/0.20\r\nAccept: application/vnd.github+json\r\n'
                             'Accept-Encoding: identity\r\nConnection: close\r\n\r\n').encode('ascii'))
                with http.client.HTTPResponse(tls) as reply:
                    reply.begin()
                    if reply.status!=200:return
                    raw=reply.read(2097153)
                    if len(raw)>2097152:return
        _available=newer(json.loads(raw))
    except (OSError,ValueError,TypeError,RecursionError,http.client.HTTPException):
        pass


def update_available():
    global _next_check
    if not bypass.enabled():return False
    with _LOCK:
        now=time.monotonic()
        if now>=_next_check:
            _next_check=now+86400
            try:threading.Thread(target=check_release,daemon=True,name='release-notice').start()
            except RuntimeError:pass
    return _available


LIST_PATHS = {service+'-'+key:'/'+kind+'/razer-'+service+'.txt'
              for service in ('pihole','adguard') for key,kind in (('allow','whitelist'),('block','blocklist'))}


def lists():
    policy=dns_lists.filter_hosts()
    return {key:dns_lists.render(path,policy=policy).decode() for key,path in LIST_PATHS.items()}


def export():
    import console
    from macvlan import private_ip
    address=os.getenv('MIRROR_LAN_IP') or os.getenv('MIRROR_BRIDGE_IP') or os.getenv('MIRROR_BIND_IP') or ''
    try:private_ip(address)
    except ValueError:address=''
    from tools import resolvers
    result=dict(address=address,lists=lists(),list_paths=LIST_PATHS,names=dns_lists.activity_names())
    try:result['resolvers']=resolvers.render(resolvers.read())
    except OSError:result['resolvers']=None
    try:
        body,details=console.ca_info()
        result['ca']=dict(pem=body.decode('ascii'),details=details,digest=hashlib.sha256(body).hexdigest())
    except (OSError,ValueError,subprocess.SubprocessError):
        result['ca']=None
    return result


def command(args):
    if not args or args in (['-h'],['--help']):
        print('Data Farm > Settings')
        print('  razer ca                              Show the public CA and its fingerprint')
        print('  razer settings address <Docker_IP>    Print client HOSTS records')
        print('  razer settings pihole allow|block     Print a Pi-hole list')
        print('  razer settings adguard allow|block    Print an AdGuard list')
        print('Redirect list output to a .txt file or download from Settings.')
        return 0
    if len(args)==2:
        if args[0]=='address':
            from macvlan import private_ip
            try:
                private_ip(args[1])
                print(dns_lists.redirect_template(args[1]),end='')
                return 0
            except ValueError:
                print('Enter a private Docker IPv4 address.')
                return 2
        if args[0] in ('pihole','adguard') and args[1] in ('allow','block'):
            print(lists()['-'.join(args)],end='')
            return 0
    print('Use razer settings --help')
    return 2


def list_buttons(attribute,suffix=''):
    buttons=[]
    for key in LIST_PATHS:
        service,rule=key.split('-')
        product='Pi-Hole' if service=='pihole' else 'AdGuard'
        label='A' if rule=='allow' else 'B'
        buttons.append(f'<button type="button" data-{attribute}="{key}" disabled>{product} {label}{suffix}</button>')
    return ''.join(buttons)


PANEL = r'''
<dialog id="hostPanel" aria-labelledby="hostTitle">
<header class="row"><div><small>DATA FARM</small><h2 id="hostTitle">Settings</h2></div>
<div class="row"><button type="button" id="hostDownload" disabled>Download</button>
<button type="button" id="hostClose" autofocus>Close &nbsp; ×</button></div></header>
<div class="host-grid">
<div class="host-tabs" role="group" aria-label="Settings section">
<button type="button" data-sheet="cert" aria-pressed="true">Certs<small>Public certificate</small></button>
<button type="button" data-sheet="address" aria-pressed="false">Address<small>Client HOSTS records</small></button>
<button type="button" data-sheet="optional" aria-pressed="false">Optional<small>Pi-hole &amp; AdGuard</small></button>
<button type="button" data-sheet="dns" aria-pressed="false">Custom DNS Resolver<small>Upstream addresses</small></button>
<button type="button" data-sheet="blocked" aria-pressed="false">Total Windows<small>Blocked domains</small></button>
<button type="button" data-sheet="storage" aria-pressed="false">Storage<small>Guides &amp; devices</small></button>
<button type="button" id="openWelcome" aria-haspopup="dialog">Welcome</button>
</div>
<section><div class="host-controls">
<label id="hostAddress" hidden>Docker address<input id="hostIP" maxlength="45" placeholder="LAN address" autocomplete="off" spellcheck="false"></label>
<div class="dns-buttons" id="hostOptional" role="group" aria-label="DNS list" dir="ltr" hidden>''' + list_buttons('list') + r'''</div></div>
<p id="hostHint" role="status"></p><div id="certInstruction" dir="ltr" hidden>Admin PowerShell: <button id="copyCertCommand" type="button" aria-label="Copy command"><code translate="no">Import-Certificate -FilePath .\Razer_CA.crt -CertStoreLocation Cert:\LocalMachine\Root</code></button> <span id="certCopyState" role="status"></span></div>
<div id="resolverPanel" class="host-body" hidden>
<label for="resolverInput">One IP address per line. The default port is 53.</label>
<textarea id="resolverInput" autocomplete="off" dir="ltr" spellcheck="false" rows="8" maxlength="65536" placeholder="9.9.9.9:9953&#10;[2620:fe::fe]:53"></textarea>
<p>Save tests each server before applying the list.</p>
<div class="row"><button type="button" id="resolverSave">Save</button><button type="button" id="resolverReset">Use Docker DNS</button></div>
<p id="resolverResult" role="status"></p></div>
<div class="host-body" id="blockedPanel" hidden></div>
<div class="host-body" id="storagePanel" hidden></div>
<pre id="hostPreview" tabindex="0" dir="ltr"></pre>
<div id="hostSubscriptions" hidden>
<div class="dns-buttons" role="group" aria-label="DNS list · URL" dir="ltr">''' + list_buttons('url',' URL') + r'''</div>
<div id="hostSubscription"><input id="hostURL" aria-label="URL" dir="ltr" readonly spellcheck="false" hidden><span id="hostCopy" role="status"></span></div>
</div></section></div>
</dialog>'''

STYLE = r'''
#openStorage{color:var(--accent);border:0;background:transparent;padding:0;display:flex;border-radius:8px;cursor:pointer}
#openStorage:hover,#openStorage:focus-visible{outline:2px solid var(--mint)}
#hostPanel [hidden]{display:none!important}
#certInstruction{margin:0 0 12px;line-height:1.6;font-size:13px;overflow-wrap:anywhere}
#hostPanel #copyCertCommand{display:inline;text-align:left;max-width:100%;background:none;padding:0;border:none;color:var(--mint);user-select:all;cursor:copy;overflow-wrap:anywhere;font-size:13px;line-height:1.6}
#copyCertCommand:is(:hover,:focus-visible){text-decoration:underline;text-underline-offset:3px}
#certCopyState{color:var(--mint)}
#hostPanel .host-tabs{overflow:auto;min-height:0;padding-inline-end:9px;overflow-wrap:anywhere}
#hostPanel .host-tabs>button{flex:none}
#hostPanel [dir=ltr]{unicode-bidi:isolate}
#hostPanel .host-body{overflow:auto;min-height:0;flex:1;overflow-wrap:anywhere;font-size:14px;line-height:1.5;padding:0 0 6px;padding-inline-end:15px}
.host-body p,.host-body small{color:var(--dim)}
.host-body summary{cursor:pointer;font-weight:600}
.host-body h3{font-size:15px;margin:16px 0 8px}
.host-body textarea{background:var(--surface);color:var(--ink);font:14px/1.6 monospace;width:100%;box-sizing:border-box;resize:vertical;border:1px solid var(--edge);border-radius:9px;padding:12px;margin-top:8px}
#hostPanel .disk-switch{display:grid;grid-template-columns:1fr 1fr;gap:7px;margin-bottom:12px}
#hostPanel .disk-switch button{text-align:center;font-weight:600;padding:10px}
#hostPanel .disk-switch button[aria-pressed=true]{color:var(--mint);border-color:var(--mint);background:color-mix(in srgb,var(--mint) 10%,var(--surface))}
.disk-chart{margin-bottom:14px}
.disk-chart .disk-head{display:flex;align-items:baseline;justify-content:space-between;gap:8px;flex-wrap:wrap}
.disk-head strong{color:var(--mint);font-size:20px;letter-spacing:-.03em}
.disk-bar{display:flex;gap:1px;align-items:stretch;background:var(--sky);border-radius:5px;height:12px;overflow:hidden;margin:12px 0}
.disk-bar span{flex-basis:0;min-width:1px}
.disk-key{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(195px,100%),1fr));gap:5px 18px}
.disk-key>div{display:flex;align-items:center;gap:7px;font-size:12px;color:var(--dim)}
.disk-key b{margin-inline-start:auto;color:var(--ink);font-variant-numeric:tabular-nums;white-space:nowrap}
.disk-key i{flex:0 0 8px;height:8px;border-radius:2px}
#hostPanel .disk-chart small{margin:10px 0 0}
.host-body .disk-row{padding:12px 14px;border:1px solid var(--edge);background:var(--surface);border-radius:10px;margin-bottom:8px}
.host-body .disk-row small{display:block;margin:5px 0}
#hostPanel #resolverSave{font-weight:600;background:var(--mint);color:var(--sky)}
#hostPanel #openWelcome{text-align:center;padding:8px;border-style:dashed;color:var(--mint)}
#hostPanel .disk-row>b{display:block;margin-top:14px;font-size:13px;color:var(--mint)}
#hostPanel .disk-history{margin-top:10px;color:var(--dim);font-size:13px;overflow-wrap:anywhere}
#hostPanel .disk-row button{color:var(--rose);margin-top:9px}
#hostPanel{height:min(724px,94vh);width:min(948px,95vw);margin:auto;padding:clamp(14px,3vw,26px);color:var(--ink);background:var(--sky);border:1px solid var(--edge);border-radius:18px;height:min(724px,94dvh);max-height:94dvh;overflow:auto;box-sizing:border-box}
#hostPanel[open]{display:flex;flex-direction:column}
#hostPanel::backdrop{background:#030e1bd9;backdrop-filter:blur(5px)}
#hostPanel .row{gap:10px;flex-wrap:wrap}
#hostPanel h2{margin:5px 0 0;font-size:22px}
#hostPanel header small{color:var(--mint);letter-spacing:.09em;font-weight:700;font-size:11px}
#hostPanel button,#hostPanel input{border:1px solid var(--edge);border-radius:8px;padding:10px 12px;font:inherit;font-size:14px;color:var(--ink);background:var(--surface)}
#hostPanel button:hover,#hostPanel button[aria-pressed=true]{color:var(--mint);border-color:var(--mint)}
#hostPanel #hostDownload{background:var(--mint);color:var(--sky);font-weight:700}
#hostPanel button:disabled{opacity:.55}
#hostPanel :is(.host-tabs,.host-body,#hostPreview){scrollbar-gutter:stable;overscroll-behavior:contain;scrollbar-width:thin;scrollbar-color:var(--edge) transparent}
#hostPanel #hostPreview{padding-inline-end:20px}
@media(max-width:650px),(max-height:560px){#hostPanel #openWelcome{grid-column:1/-1}#hostPanel .host-tabs{padding-inline-end:0;scrollbar-gutter:auto}}
.host-grid{flex:1;min-height:0;display:grid;grid-template-rows:minmax(0,1fr);grid-template-columns: minmax(155px,27%) minmax(0,1fr);gap:16px;margin-top:20px}
.host-tabs{display:flex;flex-direction:column;gap:7px}
#hostPanel .host-tabs button{text-align:start;font-weight:600;padding:clamp(8px,1.5vh,14px)}
.host-tabs small{display:block;font-weight:400;margin-top:5px}
#hostPanel section{min-width:0;min-height:0;display:flex;flex-direction:column}
.host-controls{display:flex;flex-wrap:wrap;gap:10px}
.host-controls label:not([hidden]){display:grid;gap:5px;flex:auto;min-width:0;font-size:13px;color:var(--dim)}
.host-controls input{width:100%;min-width:0}
#hostPanel .dns-buttons:not([hidden]){display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px;width:100%}
#hostPanel .dns-buttons button{min-height:40px;font-size:13px;line-height:1.25;padding:8px 3px}
#hostPanel .dns-buttons button[aria-pressed=true]{background:#1a3846;font-weight:650}
#hostSubscriptions{margin-top:12px}
#hostSubscription{display:flex;align-items:center;gap:6px;margin-top:7px}
#hostPanel #hostURL{flex:1;min-width:0;font:12px monospace;cursor:text;padding:9px}
#hostCopy{color:var(--mint);font-size:13px;overflow-wrap:anywhere;max-width:34%}#hostURL[hidden]+#hostCopy{max-width:100%}
@media(max-width:520px){#hostPanel .dns-buttons:not([hidden]){grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-height:560px){#hostPanel .host-grid{display:flex;flex-direction:column;flex:none}#hostPanel .host-tabs{display:grid;grid-template-columns:repeat(3,minmax(0,1fr))}#hostPanel .host-tabs small{display:none}#hostPanel #hostPreview{max-height:42vh}}
#hostHint:empty{display:none}
#hostHint{margin:10px 0;color:var(--dim);font-size:14px;line-height:1.5}
#hostPreview{direction:ltr;text-align:left;background:var(--surface);border:1px solid var(--edge);border-radius:10px;padding:14px;line-height:1.65;font-size:12px;white-space:pre-wrap;overflow-wrap:anywhere;flex:1;min-height:105px;overflow:auto;margin:0}
@media(max-width:650px){.host-grid{grid-template-columns:100%;grid-template-rows:auto minmax(0,1fr)}.host-tabs{display:grid;grid-template-columns:repeat(3,minmax(0,1fr))}.host-tabs small{display:none}#hostPanel .host-tabs button{padding:9px 4px;overflow-wrap:anywhere;text-align:center;min-width:0}}
'''

SCRIPT = r'''
(()=>{
  const modal=id('hostPanel'),download=id('hostDownload'),hint=id('hostHint'),preview=id('hostPreview');
  const tabs=Array.from(modal.querySelectorAll('[data-sheet]'));
  const choices=Array.from(modal.querySelectorAll('[data-list]'));
  const urls=Array.from(modal.querySelectorAll('[data-url]'));
  const field=id('hostURL'),copied=id('hostCopy');
  const command=id('copyCertCommand'),certState=id('certCopyState');
  command.addEventListener('click',async()=>{
    const text=command.textContent.trim();
    certState.textContent='';
    try{
      await navigator.clipboard.writeText(text);
      certState.textContent='Copied';
    }catch{
      const selection=window.getSelection(),range=document.createRange();
      range.selectNodeContents(command);
      selection.removeAllRanges();selection.addRange(range);
      let ok=false;
      try{ok=document.execCommand('copy');}catch{}
      certState.textContent=ok?'Copied':'Copy command';
    }
  });
  modal.addEventListener('close',()=>{certState.textContent='';});
  let sheet='cert',selected='pihole-allow',info,content,name,controller;
  function validAddress(value){
    if(value.includes(':')){
      try{return /^f[cd][0-9a-f]{2}:/i.test(value)&&/^[a-f0-9:]+$/i.test(value)&&!!new URL('http://['+value+']/');}catch{return false;}
    }
    const parts=value.split('.').map(Number);
    return parts.length===4&&parts.every(n=>Number.isInteger(n)&&n>=0&&n<256)&&parts.join('.')===value&&
      (parts[0]===10||parts[0]===172&&parts[1]>=16&&parts[1]<=31||parts[0]===192&&parts[1]===168);
  }
  function listBase(){
    const address=id('hostIP').value.trim();
    return validAddress(address)&&!address.includes(':')?'http://'+address:'';
  }
  function jsonPost(route,body){
    return protectedFetch('/data-farm-'+route,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  }
  const input=id('resolverInput'),save=id('resolverSave'),result=id('resolverResult');
  id('resolverReset').addEventListener('click',()=>{input.value='';result.textContent='Select Save to restore Docker DNS.';input.focus();});
  save.addEventListener('click',async()=>{
    if(save.disabled)return;
    const reset=id('resolverReset');
    input.readOnly=save.disabled=reset.disabled=true;
    result.textContent=input.value.trim()?'Testing DNS…':'Saving…';
    try{
      const res=await jsonPost('resolvers',{servers:input.value});
      if(res.status===400){result.textContent='Check each IP and port (1–65535). Use brackets with IPv6 ports.';return;}
      if(res.status===422){
        const {server,host}=await res.json();
        result.textContent='DNS check failed · '+server+' · '+host+' · Previous settings kept';
        return;
      }
      if(!res.ok)throw Error();
      const {servers}=await res.json();
      input.value=servers;
      result.textContent=servers?'Saved. New requests use these resolvers.':'Docker DNS restored.';
    }catch{result.textContent='Could not save DNS settings.';}
    finally{input.readOnly=save.disabled=reset.disabled=false;}
  });
  modal.addEventListener('farm-refresh',()=>{
    if(modal.open&&sheet==='blocked'&&info){
      const pos=id('blockedPanel').scrollTop;
      blockedRows();
      id('blockedPanel').scrollTop=pos;
    }
  });
  function blockedRows(){
    const box=id('blockedPanel');
    hint.textContent='Blocked domains · All Time · Additional Occurrences (AO)';
    box.replaceChildren();
    if(!data)return;
    const groups=networkGroups('http',true);
    const known=new Set(groups.map(g=>g.host));
    for(const other of networkGroups('all',true)){
      if(!known.has(other.host)&&blockedOnly(other))groups.push(other);
    }
    for(const group of groups){
      const stats=domainMetrics(group,true),row=node('div','disk-row');
      const elapsed=!stats.grouped?'—':stats.seconds==null&&stats.additional?'—':windowTime(stats.seconds||0,true);
      const title=node('div','row');
      title.append(node('b','',group.host),node('strong','','Total Windows · '+elapsed));
      row.append(title,node('small','',[
        'Total Events '+(stats.total==null?'—':integer(stats.total)),
        'AO '+(stats.grouped?integer(stats.additional):'—'),
        'Pending '+(stats.grouped?integer(stats.pending):'—')].join(' · ')));
      box.append(row);
    }
    if(!groups.length)box.append(node('p','','No blocked requests recorded.'));
  }
  let storageJob=0,storageMode='docker';
  function storageChart(box,store){
    const switcher=node('div','disk-switch'),charts=node('div','disk-chart');
    switcher.setAttribute('role','group');
    switcher.setAttribute('aria-label','Storage');
    const colors=['var(--mint)','var(--blue)','var(--gold)','var(--rose)','#ba9aff','#55cde7','#f5bc8b','#98cb60','#d296c4'];
    function chart(label,headline,parts,note){
      const card=node('div','disk-row'),head=node('div','disk-head');
      const bar=node('div','disk-bar'),key=node('div','disk-key');
      head.append(node('b','',label),node('strong','',headline));
      bar.setAttribute('aria-hidden','true');
      parts.forEach(({label,size},i)=>{
        const line=node('div'),dot=node('i'),slice=node('span');
        dot.style.background=slice.style.background=colors[i%colors.length];
        if(size>0){
          slice.style.flexGrow=String(size);
          slice.title=label+' · '+bytes(size);
          bar.append(slice);
        }
        line.append(dot,node('span','',label),node('b','',bytes(size)));
        line.title=integer(size)+' bytes';
        key.append(line);
      });
      card.append(head,bar,key);
      if(note)card.append(node('small','',note));
      charts.append(card);
    }
    const buttons=['Docker','System'].map(label=>{
      const button=node('button','',label);
      button.type='button';
      button.addEventListener('click',()=>{storageMode=label.toLowerCase();draw();});
      switcher.append(button);
      return button;
    });
    function draw(){
      const docker=storageMode==='docker';
      buttons.forEach((button,i)=>button.setAttribute('aria-pressed',String(docker===(i===0))));
      charts.replaceChildren();
      if(docker){
        const usage=store.docker;
        chart('Persistent data',bytes(usage.total),usage.parts,usage.partial?'Some volumes could not be measured.':'');
      }else{
        for(const disk of store.volumes){
          chart('Filesystem usage',bytes(disk.used)+' / '+bytes(disk.total),[
            {label:'Used',size:disk.used},{label:'Available',size:disk.available},{label:'System Reserved',size:disk.reserved}
          ],Math.round(100*disk.used/(disk.total||1))+'% used · '+disk.labels.join(' · '));
        }
      }
    }
    box.append(switcher,charts);
    draw();
  }
  async function loadStorage(message=''){
    const job=++storageJob,box=id('storagePanel');
    hint.textContent=message||'Reading storage…';box.replaceChildren();
    try{
      const res=await protectedFetch('/data-farm-storage.json');
      if(!res.ok)throw Error();
      const store=await res.json();
      if(storageJob!==job||!modal.open||sheet!=='storage')return;
      hint.textContent=message;
      storageChart(box,store);
      box.scrollTop=0;
      box.append(node('p','','Shared files, original indexes and history stay protected.'));
      const amounts=(n,size)=>integer(n)+(n===1?' file · ':' files · ')+bytes(size);
      const lines=(row,group)=>{
        const kind={archive:'Drivers & dependencies',recovery:'Recovery',download:'Download',guide:'PDF'}[group.kind];
        if(group.model)row.append(node('b','',kind+' · '+amounts(group.files.length,group.size)));
        if(group.shared)row.append(node('small','',integer(group.shared)+' shared or protected'));
        for(const file of group.files)row.append(node('small','',file.names.join(' / ')+' · '+bytes(file.size)));
        if(group.token){
          const btn=node('button','','Remove files');
          btn.type='button';
          btn.addEventListener('click',async()=>{
            const note=group.model?'Eligible files download again on access or when the device is seen on a later day.':'Eligible files download again on access.';
            const prompt=languageUI.phrase('Remove these files from Docker?')+'\n\n'+group.title+' · '+languageUI.phrase(kind)+'\n'+
                languageUI.phrase(amounts(group.files.length,group.size))+'\n\n'+languageUI.phrase(note);
            if(btn.disabled||!window.confirm(prompt))return;
            btn.disabled=true;
            try{
              const response=await jsonPost('storage',{token:group.token,confirm:true});
              if(job!==storageJob||sheet!=='storage'||!modal.open)return;
              if(response.status===409)return loadStorage('Storage changed or is busy. Review the list again.');
              if(!response.ok)throw Error();
              await loadStorage('Removed. Resource totals refresh after the next scan.');
            }catch{
              if(job===storageJob&&sheet==='storage')hint.textContent='Could not confirm removal. Check maintenance and available space, then reopen Storage.';
            }
          });
          row.append(btn);
        }
        if(group.history?.length){
          const old=node('details','disk-history');
          old.append(node('summary','','File history · '+integer(group.history.length)));
          for(const f of group.history){
            old.append(node('small','',f.names.join(' / ')+' · '+bytes(f.size)+' · '+dateTime(f.when)+' · SHA-256 '+f.sha));
            for(const source of f.sources||[])old.append(node('small','',source));
          }
          row.append(old);
        }
      };
      for(const [heading,kinds] of [['Guides',['guide']],['Public downloads',['download']],['Server-observed',['archive','recovery']]]){
        const rows=new Map();
        for(const g of store.groups){
          if(!kinds.includes(g.kind)||!(g.files.length||g.shared||g.history?.length))continue;
          const key=g.model||g;
          if(!rows.has(key))rows.set(key,[]);
          rows.get(key).push(g);
        }
        if(!rows.size&&kinds[0]==='download')continue;
        box.append(node('h3','',heading));
        if(!rows.size)box.append(node('small','','No stored items'));
        for(const groups of rows.values()){
          const row=node('details','disk-row'),title=node('summary'),first=groups[0];
          const count=groups.reduce((n,g)=>n+g.files.length,0),size=groups.reduce((n,g)=>n+g.size,0);
          title.append(node('span','',first.title),node('small','',(first.kind==='guide'?'PDF · ':'')+amounts(count,size)));
          row.append(title);
          for(const g of groups)lines(row,g);
          box.append(row);
        }
      }
    }catch{if(job===storageJob&&sheet==='storage')hint.textContent='Could not read storage. Reopen to try again.';}
  }
  function show(){
    const extra=['dns','blocked','storage'].includes(sheet);
    preview.hidden=download.hidden=extra;
    id('certInstruction').hidden=sheet!=='cert'||!info?.ca;
    id('resolverPanel').hidden=sheet!=='dns'||!info;
    id('blockedPanel').hidden=sheet!=='blocked'||!info;
    id('storagePanel').hidden=sheet!=='storage'||!info;
    tabs.forEach(t=>t.setAttribute('aria-pressed',String(t.dataset.sheet===sheet)));
    id('hostAddress').hidden=sheet!=='address';
    id('hostOptional').hidden=id('hostSubscriptions').hidden=sheet!=='optional';
    const base=listBase();
    field.hidden=true;field.value='';copied.textContent='';
    choices.forEach(b=>{
      b.disabled=!info;
      b.setAttribute('aria-pressed',String(b.dataset.list===selected));
    });
    urls.forEach(b=>{
      b.disabled=!base||!info?.list_paths[b.dataset.url];
      b.title=b.disabled?'':base+info.list_paths[b.dataset.url];
    });
    content='';preview.textContent='';download.disabled=true;
    if(!info)return;
    if(sheet==='dns'){
      hint.textContent='';
      return;
    }
    if(sheet==='blocked'){blockedRows();return;}
    if(sheet==='storage'){loadStorage();return;}
    if(sheet==='cert'){
      if(!info.ca){hint.textContent='Public CA unavailable. Check razer ca on the server.';return;}
      content=info.ca.pem;name='Razer_CA.crt';
      hint.textContent='Download and install the Cert';
      preview.textContent=info.ca.details.trim()+'\n\nPEM file SHA-256\n'+info.ca.digest+'\n\n'+content;
    }else if(sheet==='address'){
      const address=id('hostIP').value.trim();
      if(!validAddress(address)){hint.textContent='Enter the reachable Docker LAN address (private IPv4 or IPv6 ULA).';return;}
      hint.textContent='Use the Docker address reachable from your client.';
      name='Razer-HOSTS.txt';content=info.names.map(host=>address+' '+host+'\n').join('');
    }else{
      name='Razer-'+selected+'.txt';content=info.lists[selected];
      hint.textContent='A · Allowlist · B · Blocklist';
      if(!base)copied.textContent='Enter the Docker IPv4 address under Address.';
      else{field.hidden=false;field.value=base+info.list_paths[selected];}
    }
    if(sheet!=='cert')preview.textContent=content;
    preview.scrollTop=0;download.disabled=!content;
  }
  tabs.forEach(t=>t.addEventListener('click',()=>{sheet=t.dataset.sheet;show();}));
  id('hostIP').addEventListener('input',show);
  choices.forEach(b=>b.addEventListener('click',()=>{selected=b.dataset.list;show();}));
  urls.forEach(b=>b.addEventListener('click',async()=>{
    if(b.disabled)return;
    selected=b.dataset.url;show();
    const url=field.value;
    field.focus();field.select();
    try{
      await navigator.clipboard.writeText(url);
      if(field.value===url)copied.textContent='Copied';
    }catch{
      if(field.value===url)copied.textContent='Copy URL';
    }
  }));
  field.addEventListener('click',()=>field.select());
  id('hostClose').addEventListener('click',()=>modal.close());
  modal.addEventListener('close',()=>{controller?.abort();info=content=null;id('hostIP').value='';show();});
  download.addEventListener('click',()=>{
    if(!content)return;
    const link=document.createElement('a'),url=URL.createObjectURL(new Blob([content],{type:'application/octet-stream'}));
    link.href=url;link.download=name;document.body.append(link);link.click();link.remove();
    setTimeout(()=>URL.revokeObjectURL(url),30000);
  });
  id('openSettings').addEventListener('click',()=>openPanel('cert'));
  id('openStorage').addEventListener('click',()=>openPanel('storage'));
  async function openPanel(tab){
    storageMode='docker';modal.showModal();sheet=tab;hint.textContent='Reading host settings…';show();
    const job=controller=new AbortController(),timer=setTimeout(()=>job.abort(),16000);
    try{
      const response=await protectedFetch('/data-farm-settings.json',{signal:job.signal});
      if(!response.ok)throw Error();
      const values=await response.json();
      if(controller!==job||!modal.open)return;
      info=values;
      id('resolverInput').value=info.resolvers||'';
      id('resolverResult').textContent=info.resolvers==null?'Could not read saved DNS settings.':'';
      const current=window.location.hostname;
      id('hostIP').value=info.address||(validAddress(current)?current:'');
      show();
    }catch{if(controller===job)hint.textContent='Could not read settings. Close and reopen to retry.';}
    finally{clearTimeout(timer);}
  }
})();
'''
