"""Sign-in and encrypted report dialogs for the local home site."""

STYLE = r'''
.access{margin:auto;width:min(474px,94vw);max-height:90dvh;overflow:auto;padding:clamp(20px,4vw,28px);border-radius:18px;background:var(--surface);color:var(--ink);border:1px solid var(--edge);box-shadow:0 24px 76px #0007;font:inherit}
.access::backdrop{background:#030e1bd9}
.access h2{font-size:21px;margin:0}
.access p,.access label,.access details{font-size:14px;line-height:1.55;color:var(--dim);margin:10px 0}
.access label{display:block;font-weight:600;color:var(--ink);margin:18px 0 6px}
.access code{display:inline-block;color:var(--mint);background:var(--sky);padding:5px 9px;border-radius:5px;overflow-wrap:anywhere}
.access .action{display:inline-flex;align-items:center;justify-content:center;background:var(--sky);color:var(--mint);padding:9px 14px;border-radius:8px;border:1px solid var(--edge);font:inherit;font-size:14px;font-weight:600;cursor:pointer}
.access .action:hover{border-color:currentColor}
.access .tag{display:flex;gap:7px;align-items:center;color:var(--seasonal-accent);font-size:12px;letter-spacing:.06em;font-weight:650;margin-bottom:7px}
.access .input{display:flex;align-items:center;border:1px solid var(--edge);border-radius:8px;background:var(--sky)}
.access .input:focus-within{border-color:var(--mint)}
#farmPassword{min-width:0;flex:1;padding:11px;background:none;border:0;color:var(--ink);font:inherit;outline:0}
#revealPass{font-size:13px;color:var(--mint);padding:8px 14px}
#signIn{background:var(--seasonal-accent);color:#081929;width:100%;margin-top:16px}
#signIn:disabled{opacity:.65;cursor:wait}
#loginMessage,#accessError{color:var(--gold)}
#loginMessage:empty{display:none}
#lanChoice a{color:var(--gold);text-decoration:underline;text-underline-offset:3px}
#unlock details{margin:18px 0 0;border-top:1px solid var(--edge);padding-top:14px}
#unlock summary{color:var(--mint);cursor:pointer}
#signOut{font-size:13px;color:var(--dim);padding:7px}
#signOut:hover,#closeVault:hover{color:var(--mint)}
#vaultPanel{width:min(1110px,95vw)}
#vaultPanel .row{flex-wrap:wrap;justify-content:flex-start}
#vaultState{font-size:13px;font-weight:600;color:var(--gold)}
#vaultState.on{color:var(--mint)}
#closeVault{font-size:24px;color:var(--dim);margin-left:auto;width:34px}
#vaultScroll{max-height:61dvh;overflow:auto;scrollbar-gutter:stable;padding-inline-end:12px;border-block:1px solid var(--edge);margin-top:16px}
#vaultScroll table{min-width:680px;width:100%;border-collapse:collapse;table-layout:auto}
#vaultScroll th,#vaultScroll td{text-align:left;padding:13px 10px;font-size:14px;border-bottom:1px solid var(--edge);white-space:nowrap}
#vaultScroll th{position:sticky;top:0;background:var(--surface);color:var(--dim)}
#vaultScroll td:nth-child(2){overflow-wrap:anywhere;white-space:normal}
#vaultScroll .removeReport{margin-left:7px;color:#ff969d;border-color:#aa687366}
#vaultScroll small{display:block;color:var(--dim);font-size:12px}
body:not([data-access="signed"]) #chart{background:repeating-linear-gradient(to bottom,var(--edge) 0 1px,transparent 1px 25%);border-bottom:1px solid var(--edge)}
body:not([data-access="signed"]) #ports::before{content:"HTTP · 80                   —\A\A HTTPS · 443               —";display:block;white-space:pre;font-size:14px;margin-top:22px;font-weight:600}
@media(max-width:620px){nav .brand{width:100%}nav #signOut{margin-left:auto}.access h2{font-size:19px}}
'''

PANEL = r'''
<dialog class="access" id="unlock" aria-labelledby="loginTitle">
<div class="tag"><svg width="15" height="15" viewBox="0 0 16 16" stroke="currentColor" stroke-width="1.4" fill="none" aria-hidden="true"><rect x="3" y="7" width="10" height="8" rx="2"/><path d="M5 7V4a3 3 0 0 1 6 0v3M8 10v2"/></svg>Synapse 4 Offline Data Farm</div>
<h2 id="loginTitle">Sign In</h2>
<form id="signInForm" method="post">
<div id="lanChoice" hidden>
<p><a href="https://razer.home.arpa/" target="_blank" rel="noopener noreferrer">Consider upgrading to HTTPS</a></p>
<label title="HTTP exposes your password and session to anyone monitoring this network. Use a trusted LAN only."><input type="checkbox" id="acceptLAN"> I trust this network</label>
</div>
<label for="farmPassword">Password</label>
<div class="input"><input id="farmPassword" type="password" maxlength="128" autocomplete="current-password" required autofocus><button id="revealPass" type="button" aria-pressed="false">Show</button></div>
<p role="alert" id="loginMessage"></p>
<button class="action" id="signIn" type="submit">Sign In</button>
</form>
<details id="forgotten"><summary>Forgot your password?</summary>
<p>In the Docker console, run <code>razer dashboard password</code></p></details>
<p id="setupHelp" hidden>In the Docker console, run <code>razer dashboard password</code></p>
</dialog>
<dialog class="access" id="vaultPanel" aria-labelledby="vaultTitle">
<div class="row"><h2 id="vaultTitle">Razer Feedback Vault</h2><span id="vaultState"></span>
<button id="closeVault" aria-label="Close Feedback Vault" autofocus>×</button></div>
<p id="vaultSummary" role="status"></p>
<div id="vaultScroll" hidden><table><thead><tr><th>Received</th><th>Archive</th><th>Unlock Using</th><th>Action</th></tr></thead><tbody id="vaultRows"></tbody></table></div>
<p>Each ZIP keeps its original password. The server verifies its SHA-256 checksum before download.</p>
<button class="action" id="refreshVault">Refresh</button>
</dialog>
'''

SCRIPT = r'''
const access=document.body.dataset.access;
let leaving=false;
function lockScreen(){
  if(leaving)return;
  leaving=true;
  document.body.replaceChildren(node('main','','Session ended. Reopening Data Farm…'));
  window.location.reload();
}
async function protectedFetch(path,options={}){
  if(leaving||access!=='signed')throw Error('Sign in to Data Farm.');
  const response=await fetch(path,{...options,credentials:'same-origin',mode:'same-origin',
    referrerPolicy:'same-origin',cache:'no-store',redirect:'error'});
  if(response.status===401){lockScreen();throw Error('Session expired.');}
  return response;
}
async function postAccess(path,fields){
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),12000);
  try{
    return await fetch(path,{method:'POST',body:fields,mode:'same-origin',credentials:'same-origin',
      cache:'no-store',redirect:'error',referrerPolicy:'same-origin',signal:controller.signal});
  }finally{clearTimeout(timer);}
}
function promptLogin(){
  const modal=id('unlock'),password=id('farmPassword'),show=id('revealPass');
  const lan=window.location.protocol==='http:';
  if(lan){
    id('lanChoice').hidden=false;
    id('acceptLAN').required=true;
    password.disabled=true;
    id('acceptLAN').addEventListener('change',()=>{
      password.disabled=!id('acceptLAN').checked;
      if(!password.disabled)password.focus();
    });
  }
  id('status').textContent='Locked';
  id('mode').textContent='—';
  id('runState').textContent=id('updated').textContent='—';
  id('openSettings').disabled=id('openDevices').disabled=id('edit').disabled=id('openStats').disabled=id('openVault').disabled=true;
  modal.addEventListener('cancel',e=>e.preventDefault());
  if(access==='setup'){
    id('signInForm').hidden=id('forgotten').hidden=true;
    id('loginTitle').textContent='Set Up Data Farm';
    id('setupHelp').hidden=false;
  }
  show.addEventListener('click',()=>{
    const reveal=password.type==='password';
    password.type=reveal?'text':'password';show.textContent=reveal?'Hide':'Show';
    show.setAttribute('aria-pressed',String(reveal));
  });
  id('signInForm').addEventListener('submit',async e=>{
    e.preventDefault();
    if(id('signIn').disabled||access!=='locked')return;
    const fields=new URLSearchParams({password:password.value});
    if(lan){
      if(!id('acceptLAN').checked)return;
      fields.set('lan','accept');
    }
    password.value='';password.type='password';show.textContent='Show';show.setAttribute('aria-pressed','false');
    id('signIn').disabled=true;id('loginMessage').textContent='';
    try{
      const result=await postAccess('/data-farm-login',fields);
      if(result.status===204){window.location.reload();return;}
      id('loginMessage').textContent=result.status===429?'Too many attempts. Try again in one minute.':
        result.status===403?'Incorrect password. Please try again.':'Unable to sign in. Reload and try again.';
    }catch{id('loginMessage').textContent='Could not reach Data Farm. Please try again.';}
    finally{id('signIn').disabled=false;password.focus();}
  });
  modal.showModal();
}
const vaultWindow=id('vaultPanel');
let vaultController=null;
function clearVault(){
  vaultController?.abort();vaultController=null;
  id('vaultRows').replaceChildren();id('vaultScroll').hidden=true;
  id('vaultSummary').textContent=id('vaultState').textContent='';
}
async function showVault(){
  clearVault();
  if(!vaultWindow.open)vaultWindow.showModal();
  id('vaultSummary').textContent='Loading encrypted reports…';
  const controller=vaultController=new AbortController();
  const timer=setTimeout(()=>controller.abort(),15000);
  try{
    const response=await protectedFetch('/data-farm/vault/reports.json',{signal:controller.signal});
    if(!response.ok)throw Error();
    const result=await response.json();
    if(controller!==vaultController||!vaultWindow.open)return;
    const state=id('vaultState'),reports=result.reports;
    state.classList.toggle('on',result.enabled);
    state.textContent=result.enabled?'Vault Enabled':'Vault Disabled';
    state.title='New feedback reception';
    id('vaultSummary').textContent=reports.length?integer(reports.length)+(reports.length===1?' stored report':' stored reports'):'No feedback reports have been saved.';
    const rows=document.createDocumentFragment();
    for(const report of reports){
      const row=node('tr');rows.append(row);
      if(!report||!/^[a-f0-9]{32}$/.test(report.id)){
        const cell=node('td','','Archive index invalid. Download blocked.');cell.colSpan=4;row.append(cell);continue;
      }
      const name=node('td','',report.name),action=node('td'),link=node('a','action','Download ZIP');
      name.append(node('small','',integer(report.size)+' bytes · AES-256'));
      link.href='/data-farm/vault/download/'+report.id;link.download=report.name;
      const remove=node('button','action removeReport','Delete');
      remove.type='button';remove.setAttribute('aria-label','Delete '+report.name);
      remove.addEventListener('click',async()=>{
        if(remove.disabled||!window.confirm('Permanently delete this encrypted report?\n\n'+report.name+'\n\nThis cannot be undone.'))return;
        remove.disabled=true;
        try{
          const result=await protectedFetch('/data-farm/vault/delete',{method:'POST',
            headers:{'Content-Type':'application/json'},body:JSON.stringify({confirm:report.id})});
          if(!result.ok&&result.status!==404)throw Error();
          if(vaultWindow.open&&vaultController===controller)await showVault();
        }catch{
          remove.disabled=false;
          id('vaultSummary').textContent='Could not confirm deletion. Refresh the list before retrying.';
        }
      });
      action.append(link,remove);
      row.append(node('td','',report.received),name,node('td','',report.unlock),action);
    }
    id('vaultRows').replaceChildren(rows);id('vaultScroll').hidden=!reports.length;
  }catch{
    if(controller===vaultController&&!leaving)id('vaultSummary').textContent='Reports unavailable. Try Refresh.';
  }finally{clearTimeout(timer);}
}
function startSession(){
  if(access!=='signed'){promptLogin();return;}
  const ttl=Number(document.body.dataset.ttl);
  let expiry,nextTouch=0,inFlight=false;
  function expireAfter(seconds){
    clearTimeout(expiry);
    expiry=setTimeout(lockScreen,Math.max(1,seconds)*1000);
  }
  if(Number.isFinite(ttl))expireAfter(ttl);
  async function userActive(event){
    if(!event.isTrusted||document.hidden||leaving||inFlight||performance.now()<nextTouch)return;
    inFlight=true;
    try{
      const result=await postAccess('/data-farm-active',null);
      if(result.status===401||result.status===403){lockScreen();return;}
      if(result.ok){nextTouch=performance.now()+15000;expireAfter(1800);}
    }catch{nextTouch=performance.now()+3000;}
    finally{inFlight=false;}
  }
  for(const name of ['pointerdown','pointermove','wheel','keydown','input','touchstart'])
    document.addEventListener(name,userActive,{passive:true,capture:true});
  window.addEventListener('pageshow',e=>{if(e.persisted)lockScreen();});
  window.addEventListener('storage',e=>{if(e.key==='farm-sign-out')lockScreen();});
  id('signOut').hidden=false;
  id('signOut').addEventListener('click',async()=>{
    id('signOut').disabled=true;
    try{
      const reply=await postAccess('/data-farm-logout',null);
      if(!reply.ok)throw Error();
      try{localStorage.setItem('farm-sign-out',String(Date.now()));}catch{}
      lockScreen();
    }catch{
      id('signOut').disabled=false;
      id('accessError').textContent='Sign out failed. Check your connection and retry.';
      id('accessError').hidden=false;
    }
  });
  setupDevicePanel();
  welcome(true);
  id('openVault').addEventListener('click',showVault);
  id('closeVault').addEventListener('click',()=>vaultWindow.close());
  vaultWindow.addEventListener('close',clearVault);
  id('refreshVault').addEventListener('click',showVault);
  setInterval(tick,1000);
  update();
}
'''
