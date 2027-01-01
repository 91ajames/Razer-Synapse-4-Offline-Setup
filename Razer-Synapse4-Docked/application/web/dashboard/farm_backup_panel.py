"""Dashboard statistics only. Files stay in the browser until selected for review."""

STYLE = r'''
#statsPanel{margin:auto;width:min(510px,94vw);max-height:90dvh;overflow:auto;padding:clamp(16px,4vw,26px);border-radius:18px;background:var(--surface);color:var(--ink);border:1px solid var(--edge);box-shadow:0 24px 76px #0007;font:inherit}
#statsPanel::backdrop{background:#030e1bd9}
#statsPanel h2{font-size:21px}
#statsPanel p,#statsPanel label{font-size:14px;line-height:1.55;margin:9px 0;color:var(--dim)}
#statsPanel h3{font-size:16px;margin:0 0 6px}
#statsPanel .actions{display:flex;flex-wrap:wrap;align-items:center;gap:10px}
#statsPanel .action,#statsPanel input::file-selector-button{display:inline-flex;align-items:center;justify-content:center;background:var(--sky);color:var(--mint);padding:9px 13px;border-radius:8px;border:1px solid var(--edge);text-decoration:none;font:inherit;font-size:14px;font-weight:600;cursor:pointer}
#statsPanel .action:hover,#statsPanel input::file-selector-button:hover{border-color:currentColor}
#statsPanel .restore{border-top:1px solid var(--edge);padding-top:18px;margin-top:20px}
#statsFile{display:block;margin:10px 0 0;max-width:100%;color:var(--dim);font:inherit;font-size:14px}
#statsPanel #statsStatus{color:var(--mint);white-space:pre-line;overflow-wrap:anywhere}
#statsPanel #statsStatus:empty{margin:0}
#statsPanel #statsStatus.warn,#statsPanel #replaceStats{color:var(--gold)}
#statsPanel #statsReview{padding:12px 14px;background:var(--sky);border-radius:10px}
#statsReview label{display:flex;gap:10px;align-items:flex-start;color:var(--ink)}
#statsReview input{margin-top:4px;accent-color:var(--mint)}
#statsPanel [hidden]{display:none}
#statsPanel :disabled{opacity:.55;cursor:default}
#closeStats{color:var(--dim);font-size:24px;width:34px}
'''
PANEL = r'''
<dialog id="statsPanel" aria-labelledby="statsHeading">
<div class="row"><h2 id="statsHeading">Backup &amp; Restore</h2><button type="button" id="closeStats" aria-label="Close">×</button></div>
<p>Save statistics, the last 24 hourly intervals, maintenance history and your layout, including the chart range. Resource files, host settings, certificates and Vault contents stay on this server.</p>
<div class="actions"><a class="action" href="/data-farm-backup.jsonl" download>Download Backup</a>
<a class="action" id="previousStats" href="/data-farm-previous.jsonl" download hidden>Download Previous Copy</a></div>
<div class="restore"><h3>Restore Statistics</h3>
<label for="statsFile">Choose a trusted Data Farm backup to review. Confirming a restore replaces the saved statistics for everyone.</label>
<input type="file" id="statsFile" accept=".jsonl,application/octet-stream">
<p role="status" aria-live="polite" id="statsStatus"></p>
<div id="statsReview" hidden>
<p id="statsComparison"></p>
<p>Uptime, This Run, pending repeats, stored files and recovery status stay live. One copy of the current statistics will be kept until the next restore.</p>
<label><input type="checkbox" id="acceptStats" autocomplete="off">Replace saved statistics, including today, and restore the layout if included. Remove records absent from the backup.</label>
<div class="actions"><button type="button" class="action" id="replaceStats" disabled>Replace Statistics</button>
<button type="button" class="action" id="cancelStats">Cancel</button></div>
</div></div>
</dialog>
'''
SCRIPT = r'''
(()=>{
  const modal=id('statsPanel'), input=id('statsFile'), status=id('statsStatus');
  const review=id('statsReview'), agree=id('acceptStats'), apply=id('replaceStats'), close=id('closeStats');
  let ticket='', file=null, busy=false;
  function message(text,warn=false){
    status.textContent=text;status.classList.toggle('warn',warn);
  }
  function clearReview(){
    agree.checked=false;apply.disabled=true;review.hidden=true;
    ticket='';file=null;input.value='';message('');
  }
  id('openStats').addEventListener('click',()=>{clearReview();modal.showModal();});
  modal.addEventListener('cancel',e=>{if(busy)e.preventDefault();});
  modal.addEventListener('close',clearReview);
  close.addEventListener('click',()=>modal.close());
  id('cancelStats').addEventListener('click',clearReview);
  agree.addEventListener('change',()=>{apply.disabled=busy||!ticket||!agree.checked;});
  async function submit(commit){
    if(busy||!file||(commit&&(!ticket||!agree.checked)))return;
    busy=input.disabled=close.disabled=true;
    review.hidden=true;apply.disabled=true;
    message(commit?'Replacing saved statistics…':'Checking file and reading totals…');
    try{
      const response=await protectedFetch('/data-farm-restore',{method:'POST',mode:'same-origin',referrerPolicy:'same-origin',
        credentials:'same-origin',cache:'no-store',redirect:'error',
        headers:{'Content-Type':'application/octet-stream','X-Data-Farm-Review':commit?ticket:'preview'},body:file});
      const result=await response.json();
      if(!response.ok)throw Error(result.error||'Backup unavailable.');
      if(commit){
        if(!result.restored)throw Error('Restore could not be confirmed. Check the dashboard.');
        clearReview();id('previousStats').hidden=false;
        message('Statistics restored. The dashboard will refresh with the next report.');
      }else{
        if(!result.ticket)throw Error('Unable to review this file.');
        ticket=result.ticket;
        message('Backup from '+dateTime(result.created)+'\n'+integer(result.days)+' days · '+integer(result.runs)+' maintenance runs · '+integer(result.windows)+' repeat windows');
        id('statsComparison').textContent='All-time Razer requests will change from '+
          (data?integer(counter(data.overall,'razer_requests')):'—')+' to '+integer(result.requests)+'.';
        review.hidden=false;
      }
    }catch(e){
      clearReview();
      message(e instanceof TypeError?(commit?'Connection lost. Check the dashboard before retrying.':'Could not read the backup. Try again.'):e.message,true);
    }finally{busy=input.disabled=close.disabled=false;}
  }
  input.addEventListener('change',()=>{
    const selected=input.files[0];ticket='';file=selected;review.hidden=true;agree.checked=false;message('');
    if(!file)return;
    if(!file.size||file.size>512*1024*1024){clearReview();message('Choose a nonempty backup up to 512 MiB.',true);return;}
    submit(false);
  });
  apply.addEventListener('click',()=>submit(true));
})();
'''

