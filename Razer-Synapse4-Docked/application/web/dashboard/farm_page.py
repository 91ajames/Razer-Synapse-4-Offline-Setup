"""Self-contained local dashboard. No remote assets, scripts or analytics."""
import farm_activity
import farm_access
from tools import device_panel, farm_languages, portal_settings
import farm_backup_panel
import farm_layout
import farm_transfers
from farm_themes import LANDSCAPE, PICKER, STYLE, SCRIPT as THEME_SCRIPT

PAGE = r'''<!doctype html>
<html lang="en" data-month="12"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark"><title>Data Farm · Razer Synapse 4 Offline</title>
<link rel="icon" href="/fav.ico" sizes="16x16 32x32 48x48 64x64" type="image/x-icon">
<link rel="icon" href="/razer-sneki-device.gif" type="image/gif" media="(prefers-reduced-motion: no-preference)">
<script src="/data-farm.js" defer></script>
<style>
*{box-sizing:border-box}
html{scrollbar-gutter:stable}
html:has(dialog[open]),body:has(dialog[open]){overflow:hidden;overscroll-behavior:none}
dialog{overscroll-behavior:contain}
#maintenanceResults .explain span{display:block}
#transferSources .source-key{padding:0;background:none;text-align:start;border:0;color:var(--mint);font:inherit;font-weight:600;text-decoration:underline dotted;text-underline-offset:4px;cursor:help}
#transferSources .source-key::after{content:" ⓘ";font-size:.9em}
#transferSources .source-note{display:none;font-size:13px;line-height:1.45;max-width:50ch;color:var(--dim);margin-top:5px}
#transferSources .source-key:is(:hover,:focus,[aria-expanded=true])+.source-note{display:block}
#serviceLink[hidden]{display:none}
#req,.port .row small{text-align:end;white-space:normal;overflow-wrap:anywhere}
#showResults,#openWelcome{font-weight:650;color:var(--mint)}
#showResults,#welcomeLanguage,#closeResults{border:1px solid var(--edge);border-radius:8px;padding:7px 12px;font-size:14px}
#showResults:hover,#welcomeLanguage:hover,#closeResults:hover{border-color:var(--mint)}
#showResults{margin-top:15px}
#maintenanceResults,#welcome{font:inherit;color:var(--ink);background:var(--sky);border:1px solid var(--edge);border-radius:18px;width:min(650px,94vw);max-height:90dvh;padding:clamp(16px,3vw,30px);overflow:auto}
#maintenanceResults::backdrop,#welcome::backdrop{background:#020d1bba;backdrop-filter:blur(6px)}
#maintenanceResults p,#welcome p{font-size:14px;line-height:1.55;color:var(--dim);margin:8px 0}
#maintenanceResults section{margin-top:18px;border-radius:12px;background:var(--surface);padding:16px}
#maintenanceResults h3{margin:0 0 6px;color:var(--mint);font-size:15px}
#maintenanceResults h3 span{margin-inline-start:5px}
#maintenanceResults .result-list div{display:flex;align-items:baseline;justify-content:space-between;gap:14px;border-top:1px solid var(--edge);padding:7px 0;font-size:14px}
#maintenanceResults b{color:var(--gold);font-variant-numeric:tabular-nums;white-space:nowrap}
#compareBar{display:block;width:100%;height:10px;accent-color:var(--mint);margin-top:12px}
#compareBar[hidden]{display:none}
#welcome{text-align:center;width:min(850px,94vw);background:radial-gradient(ellipse at 95% 0%,#15525c,transparent 58%),var(--sky);padding:clamp(20px,4vw,42px)}
#welcome h2{font:500 clamp(30px,4vw,46px)/1.1 Georgia,serif;margin:10px 0 12px}
#welcome header small,#welcome dt{color:var(--mint);font-weight:650;letter-spacing:.04em}
#welcome .intro{font-size:16px;color:var(--ink);max-width:66ch;margin-inline:auto}
#welcome .flow{margin:20px 0;display:grid;gap:24px 12px;grid-template-columns:1fr 1fr}
#welcome .flow section{position:relative;border-radius:12px;background:var(--surface);border:1px solid var(--edge);padding:13px 16px}
#welcome .flow section:nth-child(2) b{color:var(--mint)}
#welcome .flow section:nth-child(3) b{color:var(--gold)}
#welcome .flow section:first-child:after{content:'';position:absolute;left:25%;width:50%;top:calc(100% + 11px);height:13px;border:2px solid #518988;border-bottom:none;border-radius:8px 8px 0 0}
#welcome .flow section:first-child:before,#welcome .flow section:nth-child(3):after{content:'';position:absolute;left:50%;top:100%;height:12px;border-left:2px solid #518988}
#welcome .flow section:nth-child(3):after{height:24px;border-color:var(--gold);border-left-style:dotted}
#welcome .flow b{color:var(--ink);font-size:16px}
#welcome .flow section:first-child,#welcome .flow section:last-child{grid-column:1/-1;border-color:#34756c}
#welcome .flow p{margin-bottom:0}
#welcome dl{display:grid;grid-template-columns:1fr 1fr;gap:12px 24px;font-size:14px}
#welcome dd{margin:4px 0 0;line-height:1.5;color:var(--dim)}
#welcome .row{flex-wrap:wrap;gap:15px}
#welcome label{display:flex;gap:7px;align-items:center;cursor:pointer}
#welcome .action{border:0;background:var(--mint);color:#071c20;font-weight:700;padding:12px 20px;border-radius:8px}
@media(max-width:560px){#welcome dl,#welcome .flow{grid-template-columns:1fr;gap:10px}
#welcome .flow section:before,#welcome .flow section:after{display:none}
#welcome .flow section:nth-child(2),#welcome .flow section:nth-child(3){border-top:3px solid var(--mint)}
#welcome .flow section:nth-child(3){border-top-color:var(--gold)}}
:root{--sky:#091626;--surface:#102438;--edge:#243c50;--ink:#edf6f7;--dim:#a2b9ca;--mint:#80e3c9;--gold:#ffcb84;--rose:#fc9393;--blue:#8dbffc}
body{margin:0;background:radial-gradient(ellipse at 75% 2%,#12324a 0,transparent 42%),var(--sky);color:var(--ink);font:15px/1.5 "Segoe UI",system-ui,sans-serif;font-variant-numeric:tabular-nums}
a,button,select{color:inherit;font:inherit}a{text-decoration:none}button,select{cursor:pointer}button{background:none;border:0}button:focus-visible,a:focus-visible,select:focus-visible,summary:focus-visible{outline:3px solid var(--gold);outline-offset:3px}
#releaseLink{color:var(--mint);font-weight:700;white-space:nowrap}
.scene-setting label .sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
main,nav,footer{width:min(1180px,92%);margin:auto}nav,.row,.brand,.button,.status,.legend,.heading,.summary,footer{display:flex;align-items:center}nav,.row,.heading,.summary,footer{justify-content:space-between}nav{height:80px;gap:15px}.brand{font-weight:600;gap:11px}.brand small{color:var(--dim);font-weight:400;font-size:13px;padding-left:12px;border-left:1px solid #42576a}.button{display:inline-flex;gap:8px;border:1px solid #587581;border-radius:9px;background:#173447;font-size:14px;padding:9px 15px;font-weight:600}.button:hover{background:#21485b;border-color:var(--mint)}
.hero{position:relative;isolation:isolate;overflow:hidden;display:flex;align-items:center;border-radius:20px;border:1px solid #345467;min-height:208px;background:linear-gradient(115deg,#102b40,#163650 58%,#20556a)}.copy{padding:26px 34px;position:relative;z-index:1}.hero svg.land{position:absolute;z-index:0;right:0;width:73%;height:100%;bottom:0}.status{font-weight:650;letter-spacing:.12em;text-transform:uppercase;font-size:11px;gap:9px;color:var(--mint)}
.status:before{content:"";display:block;width:8px;height:8px;background:currentColor;border-radius:50%;box-shadow:0 0 0 4px #7debd425}.status.wait{color:var(--gold)}h1,h2,p{margin:0}h1{font:normal clamp(44px,5.5vw,70px)/1.14 Georgia,"Times New Roman",serif;letter-spacing:-.04em;margin:8px 0;color:#fff9eb}.hero p{color:#c5d9e3;font-size:14px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}.hero p b{font-weight:600;color:#fff}.hero p span+span:before{content:"·";margin-right:10px}
.heading{margin:23px 0 14px;flex-wrap:wrap;gap:12px}h2{font-size:18px;font-weight:630;letter-spacing:-.02em}small,.sub,.legend,th{font-size:13px;color:var(--dim)}.segment{display:flex;background:#09192a;border:1px solid var(--edge);border-radius:10px;padding:3px;gap:2px}.segment button{padding:6px 14px;color:var(--dim);font-size:13px;border-radius:7px;font-weight:600}.segment button[aria-pressed=true]{background:#28445b;color:white}.segment button:hover{color:white}
article{min-width:0;background:linear-gradient(110deg,#11273c,#102237);border:1px solid var(--edge);border-radius:15px;padding:21px 22px}
.board .summary.transfer-breakdown{grid-template-columns:repeat(5,minmax(0,1fr));row-gap:16px}
.board .transfer-breakdown>div:first-child{border:0;padding-left:0}
.board .transfer-breakdown>div{overflow-wrap:anywhere}
@container (max-width:780px){.board .summary.transfer-breakdown{grid-template-columns:repeat(2,minmax(0,1fr))}.board .transfer-breakdown>div:nth-child(odd){border:0;padding-left:0}}
.card{display:flex;flex-direction:column;gap:7px;position:relative;overflow:hidden}.card .row{color:#c6dae5;font-size:14px;font-weight:550}.card svg{color:var(--accent);padding:7px;box-sizing:content-box;background:color-mix(in srgb,var(--accent) 9%,transparent);border-radius:9px}.card strong{font-size:clamp(26px,2.2vw,34px);font-weight:640;letter-spacing:-.04em;line-height:1.2}.card strong span{color:var(--accent);font-size:.65em;font-weight:500;letter-spacing:0}
.row{gap:10px}.row small{white-space:nowrap}
.legend{gap:5px 12px;margin:14px 0 0;flex-wrap:wrap}.legend span{display:inline-flex;align-items:center;gap:5px}.legend i{display:inline-block;width:9px;height:9px;background:var(--c);border-radius:3px}
select{background:#102236;border:1px solid #395367;border-radius:8px;font-size:13px;padding:6px 9px}
.port-total{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap;font-size:13px;border-top:1px solid var(--edge);padding-top:11px;margin-top:15px}.port-total b{margin-right:auto;font-weight:550}.port-total span:first-of-type{color:var(--blue)}.port-total span:last-child{color:var(--mint)}.ports .row{margin-bottom:3px}.port .row{font-size:14px}.track{display:flex;overflow:hidden;border-radius:5px;height:7px;margin:6px 0 10px}.port .values{display:flex;gap:4px 13px;flex-wrap:wrap;font-size:13px}.port b{font-weight:550}.sub{margin-top:4px}
.summary{margin-top:20px;gap:8px;display:grid;grid-template-columns:repeat(6,1fr)}.summary>div+div{padding-left:20px;border-left:1px solid var(--edge)}.summary strong{display:block;font-size:21px;font-weight:550}.summary strong span{font-size:15px;color:#a9c7db}.table{overflow-x:auto;margin-top:12px}table{width:100%;border-collapse:collapse;text-align:left;font-size:14px}th,td{padding:12px 6px;border-bottom:1px solid var(--edge)}tbody tr:last-child td{border-bottom:none}th{font-weight:500}th:nth-last-child(-n+2),td:nth-last-child(-n+2){text-align:right;white-space:nowrap}td:first-child{color:#cbdeeb;overflow-wrap:anywhere}td:nth-last-child(2){color:var(--mint)}td:nth-last-child(1){color:var(--gold)}
#more{color:var(--mint);font-weight:600;font-size:13px;padding:8px}.placeholder{text-align:center!important;color:var(--dim)!important;padding:28px}details p{max-width:940px;margin:8px 0}.quote{font:italic 22px/1.4 Georgia,serif;text-align:center;color:#e7d8bc;padding:28px 20px}.quote b{font:600 12px system-ui;display:block;margin-top:10px;letter-spacing:.13em;text-transform:uppercase;color:var(--gold)}footer{padding:18px 0 30px;border-top:1px solid var(--edge);gap:16px;color:var(--dim);font-size:12px}#message{color:var(--gold);padding:10px 0}
@media(max-width:970px){.summary{grid-template-columns:repeat(3,1fr);row-gap:18px}.summary>div:nth-child(4){border:0;padding-left:0}.hero svg.land{width:67%;opacity:.77}.copy{background:linear-gradient(90deg,#102b40 0%,#102b4099 60%,transparent)}}
@media(max-width:620px){body{font-size:14px}nav{height:67px;gap:6px}.brand small{display:none}.brand{font-size:13px;gap:6px}.brand svg{width:24px}.button{font-size:12px;padding:8px 10px;gap:5px}.hero{align-items:flex-start;min-height:212px}.copy{padding:20px 18px;width:100%;background:linear-gradient(#102b40,#102b4099 55%,transparent)}.hero svg.land{width:100%;height:67%;opacity:.86}.hero p{font-size:12px}.heading{margin-top:16px}.heading h2{font-size:16px}.segment button{font-size:12px;padding:5px 8px}article{padding:16px 14px;border-radius:12px}.card{padding:13px 12px;gap:6px}.card svg{width:15px;height:15px;padding:4px}.card .row{font-size:12px;gap:2px}.card strong{font-size:24px}.card small{font-size:11px}.row h2{font-size:16px}.summary{grid-template-columns:1fr 1fr;gap:13px}.summary>div+div{padding-left:0;border:0}.summary strong{font-size:17px}.legend{gap:12px;font-size:12px}.table table{font-size:12px}th,td{padding:10px 5px}th{font-size:11px}.table td:first-child{max-width:106px}.quote{font-size:19px;padding:25px 3px}footer{flex-wrap:wrap}#updated{white-space:normal}.sub{font-size:12px}}
@media(max-width:420px){.brand{max-width:110px;line-height:1.15}.button{white-space:nowrap}.button span{display:none}.row small{white-space:normal;text-align:right}.table th{white-space:nowrap}.sub{line-height:1.5}.card .row{min-height:32px}.card small{overflow-wrap:anywhere}}
html{min-height:100%;background-color:var(--sky);scrollbar-gutter:stable}
body{min-height:100vh;background-repeat:no-repeat}
#activity{scroll-margin:16px}#activity:focus{outline:2px solid var(--edge)}
#serviceLink{display:inline-flex;align-items:center;gap:8px;margin-top:14px;padding:5px 10px;border-radius:8px;border:1px solid var(--edge);background:var(--sky);font-size:13px;line-height:1.5;color:var(--ink)}
#serviceLink svg,#postCount{color:var(--mint)}#postTime{color:var(--dim)}#serviceLink:hover{border-color:var(--mint)}
.copy{padding-block:19px}h1{font-size:clamp(42px,5vw,63px)}
#activity .row{flex-wrap:wrap}#activity .sub{max-width:80ch}#activity .legend-note{margin-top:14px;max-width:none}
th:nth-child(n+4),td:nth-child(n+4){text-align:right;white-space:nowrap}
td.pending{color:var(--rose);font-weight:620}
@media(max-width:620px){
.hero{min-height:249px}.hero svg.land{height:56%;width:100%}.copy{padding:14px 16px 20px}
#serviceLink{font-size:12px;gap:6px;margin-top:9px;flex-wrap:wrap}
}
''' + STYLE + farm_layout.STYLE + farm_activity.STYLE + farm_transfers.STYLE + farm_backup_panel.STYLE + farm_access.STYLE + device_panel.STYLE + portal_settings.STYLE + farm_languages.STYLE + r'''
</style></head><body data-access="%%ACCESS%%" data-ttl="%%TTL%%" data-layout='%%LAYOUT%%'>
<nav><div class="brand"><svg width="32" height="32" viewBox="0 0 32 32" fill="none" stroke="#80e3c9" stroke-width="2" stroke-linejoin="round"><path d="M16 2L2 10l14 8 14-8zM2 16l14 8 14-8M2 22l14 8 14-8"/><path d="M12 10h8m-4-4v8" stroke="#ffcb84"/></svg>Synapse 4 Offline <small>Docker v0.20 <a id="releaseLink" href="https://github.com/91ajames/Razer-Synapse-4-Offline-Setup/releases" target="_blank" rel="noopener noreferrer" hidden>UPDATE AVAILABLE</a></small></div>
<div class="preferences">
''' + PICKER + farm_languages.PICKER + r'''
</div>
<button type="button" class="button" id="openVault" aria-haspopup="dialog" aria-controls="vaultPanel"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#ffcb84" stroke-width="1.8"><rect x="4" y="10" width="16" height="12" rx="3"/><path d="M7 10V7a5 5 0 0110 0v3M12 14v4"/></svg>Razer Feedback Vault</button>
<button id="signOut" hidden>Sign Out</button><span id="accessError" role="alert" hidden></span></nav>
<main>
<section class="hero">
''' + LANDSCAPE + r'''
<div class="copy"><div id="status" class="status wait">Connecting</div><h1>Data Farm</h1>
<p><span id="mode">Local mirror</span><span>Uptime <b id="up">—</b></span></p>
<a href="#activity" id="serviceLink" hidden title="Show ec.razer.com activity. Counts blocked POSTs to /7/servicelog/put since local midnight."><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><path d="M0 12h5l4-9 5 18 4-9h6"/></svg><span>Service log · <b id="postCount">—</b> <span id="postUnit">POSTs</span> today<span id="postTime"></span></span><span aria-hidden="true">↓</span></a></div></section>
<div id="message" hidden role="status"></div><noscript>Enable JavaScript to view local activity.</noscript>
''' + farm_layout.TOOLBAR + farm_backup_panel.PANEL + r'''
<section class="board" id="board">
<article class="card" data-title="Locally Served" style="--accent:var(--mint)"><div class="row">Locally Served<svg width="20" height="20" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.8" fill="none"><path d="M12 16V3m-6 6 6-6 6 6M3 14v5a2 2 0 002 2h14a2 2 0 002-2v-5"/></svg></div><strong id="delivered">—</strong><small>Potential download savings</small><a id="localLink" href="#activity" title="Show local resource requests during this server run"><b id="links">—</b> <span id="linkLabel">Local Requests</span> ↓</a></article>
<article class="card" data-title="Downloads" style="--accent:var(--gold)"><div class="row">Downloads<svg width="20" height="20" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.8" fill="none"><path d="M12 2v14m-6-6 6 6 6-6M3 14v5a2 2 0 002 2h14a2 2 0 002-2v-5"/></svg></div><strong id="downloaded">—</strong><small>From original servers</small></article>
<article class="card" data-title="Secure Traffic" style="--accent:var(--rose)"><div class="row">Secure Traffic<svg width="20" height="20" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.8" fill="none"><path d="M2 7h19l-5-5M22 17H3l5 5"/></svg></div><strong id="bypass" title="Both directions">—</strong><small>Both directions</small></article>
<article class="card" data-title="Preserved Resources" style="--accent:var(--blue)"><div class="row">Preserved Resources<button id="openStorage" type="button" aria-label="Storage" title="Storage"><svg width="20" height="20" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.8" fill="none"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 4 18 4 18 0V5M3 12c0 4 18 4 18 0"/></svg></button></div><strong id="stored">—</strong><small id="files" title="Files stored across original, recovery, update and device storage. Several records may reference one file.">Resource files</small></article>
''' + farm_transfers.PANEL + r'''
<article class="ports" data-title="Published Ports" style="--span:4">
<div class="row"><h2>Published Ports</h2><small id="req">—</small></div>
<div class="legend"><span style="--c:var(--blue)"><i></i>HTTP Inbound</span><span style="--c:var(--mint)"><i></i>HTTP Outbound</span><span style="--c:var(--rose)"><i></i>Secure</span></div>
<div id="ports" aria-label="Razer traffic by port"></div>
<div class="port-total" id="portTotal" title="HTTP and HTTPS traffic for approved destinations, including Secure traffic."></div>
</article>
<article data-title="Upstream Transfers" style="--span:12"><div class="row"><h2>Upstream Transfers</h2><small id="rangeName">All time</small></div><div class="summary transfer-breakdown">
<div><small>Initial Download</small><strong id="initial">—</strong></div><div><small>Updates &amp; Checks</small><strong id="updates">—</strong></div><div><small>Recovery</small><strong id="recovery">—</strong></div><div><small>Secure Received</small><strong id="received">—</strong></div><div><small>Secure Sent</small><strong id="sent">—</strong></div></div></article>
<article id="maintenance" data-title="Maintenance" style="--span:12">
<div class="row"><h2>Maintenance</h2><b id="runState" class="state">Waiting for schedule</b></div>
<div class="schedule">
<div><small id="runLabel">Latest run</small><strong id="runDate">—</strong><span id="runResult"></span></div>
<div><small>Duration</small><strong id="elapsed">—</strong><span id="runEnd"></span></div>
<div><small id="nextRunKind">Next Automatic Run</small><strong id="remaining">—</strong><span id="due"></span></div>
</div>
<div class="summary">
<div title="Original index entries, archives and recovery records verified during the integrity audit"><small>Verified Records</small><strong id="checked">—</strong></div>
<div title="Changed resource entries activated during this period"><small>Updated</small><strong id="activated">—</strong></div>
<div title="Resources recovered during this period, including reused objects"><small>Recovered</small><strong id="recovered">—</strong></div>
<div title="Each HTTP 404 received from an original server during this period. Repeat checks count separately."><small>Upstream 404</small><strong id="upstream404">—</strong></div>
<div title="Resources currently paused after three failed recovery attempts for the same version. New client 404 responses still count in Daily Transfers."><small id="pausedLabel">Suspended Now</small><strong id="suspended">—</strong></div>
<div title="Response data downloaded during this period."><small>Downloaded</small><strong id="runBytes">—</strong></div>
</div>
<button type="button" id="showResults" aria-haspopup="dialog">View results</button></article>
''' + farm_activity.PANEL + r'''
</section>
<div class="quote">“Life happens wherever you are, whether you make it or not.”<b>Uncle Iroh</b></div></main>
<footer><span>Razer Synapse 4 Offline · Local Data Farm</span><span id="updated">Waiting for the first report</span></footer>
''' + farm_activity.TIP + farm_transfers.TIP + farm_access.PANEL + device_panel.PANEL + portal_settings.PANEL + farm_languages.PANEL + r'''
<dialog id="maintenanceResults" aria-labelledby="resultsTitle">
<header class="row"><h2 id="resultsTitle">Maintenance</h2><button type="button" id="closeResults" autofocus>Close &nbsp; ×</button></header>
<p id="resultPeriod"></p>
<section id="transferDetail" hidden><h3 class="row">Download Details <b id="resultBytes"></b></h3>
<div class="result-list" id="transferSources"></div>
<progress id="compareBar" aria-label="Verified unchanged bodies" hidden></progress>
<p id="transferNote"></p><p class="explain"><span>Downloaded includes comparison data.</span><span>Updated counts activated changes.</span><span>Recovered counts restored files.</span></p></section>
<section id="recoveryCauses" hidden><h3>Why resources are suspended</h3>
<p>Suspended Now <b id="recoveryCauseTotal"></b></p>
<div class="result-list" id="recoveryReasons"></div></section>
<p id="measureLabel"></p></dialog>
<dialog id="welcome" aria-labelledby="welcomeTitle">
<header class="row"><small>RAZER SYNAPSE 4 OFFLINE</small><button id="welcomeLanguage" type="button">Language</button></header>
<h2 id="welcomeTitle" tabindex="-1" autofocus>Welcome to Data Farm</h2>
<p class="intro">Thank you for giving this setup a try. If you’re moving to UnSynapsed, you can keep using your saved Synapse files along the way.</p>
<div class="flow">
<section><b>Local check</b><p>Docker looks for a verified copy first.</p></section>
<section><b>Offline</b><p>Found it? Your PC gets the saved file over the local network.</p></section>
<section><b>Online</b><p>Missing? When allowed, Docker downloads, checks and saves the file before serving it.</p></section>
<section><b>Recovery</b><p>Failed checks can retry. After three failures, automatic recovery pauses. Open Maintenance for the reasons.</p></section>
</div>
<dl>
<div><dt>Settings</dt><dd>Set up client addresses, the certificate and DNS. Manage local files in Storage.</dd></div>
<div><dt>Device &amp; Drivers</dt><dd>Find guides and drivers. Server-observed means a PC requested a device file.</dd></div>
<div><dt>Daily Transfers</dt><dd>Pick a day to explore downloads, checks and requests.</dd></div>
<div><dt>Network Activity</dt><dd>See local files and blocked requests. Secure connections keep their paths private.</dd></div>
<div><dt>Backup &amp; Restore</dt><dd>Save your layout and statistics separately from resource files.</dd></div>
<div><dt>Razer Feedback Vault</dt><dd>Review saved feedback archives.</dd></div>
</dl>
<form method="dialog" class="row"><label><input type="checkbox" id="hideWelcome">Don’t show again</label><button class="action">Get started</button></form>
</dialog>
</body></html>'''

SCRIPT = r'''(() => {
'use strict';
const id = name => document.getElementById(name);
''' + farm_languages.SCRIPT + THEME_SCRIPT + r'''
const node = (tag,cls='',text='') => {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  el.textContent = text;
  return el;
};
const integer = n => Number(n || 0).toLocaleString('en-US');
function bytes(n) {
  const units = ['B','KB','MB','GB','TB','PB','EB'];
  const fixed = units.indexOf(id('units').value);
  if(fixed>0){
    const value=(n||0)/(1000**fixed);
    const precision=value&&value<1?Math.min(3*fixed,Math.ceil(-Math.log10(value))+2):2;
    return value.toLocaleString('en-US',{maximumFractionDigits:precision})+' '+units[fixed];
  }
  let value = n || 0, i = 0;
  while (value >= 1000 && i < units.length-1) {value /= 1000; ++i;}
  return value.toLocaleString('en-US',{maximumFractionDigits:value >= 100 ? 0 : value >= 10 ? 1 : 2}) + ' ' + units[i];
}
function size(name,n) {
  const [value,units] = bytes(n).split(' ');
  id(name).replaceChildren(value+' ',node('span','',units));
  id(name).title = integer(n)+' bytes';
}
function duration(total) {
  const secs = Math.max(0,Math.floor(total));
  const h = Math.floor(secs/3600), m = Math.floor(secs/60)%60, s = secs%60;
  return [h && h+'h',m && m+'m',s && s+'s'].filter(Boolean).join(' ') || '0s';
}
const utc = s => new Date(s*1000).toISOString().slice(0,10);
const today=()=>data.today||utc(data.updated);
let clocks;
function serverClock(){
  const zone=data?.timezone||'UTC';
  if(clocks?.zone!==zone){
    const options={year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'};
    const format=(locale,settings)=>new Intl.DateTimeFormat(locale,{...settings,timeZone:zone});
    clocks={zone,local:format('sv-SE',options),short:format('en-US',{timeZoneName:'short'})};
  }
  return clocks;
}
const iso=s=>serverClock().local.format(s*1000).replace(',','');
const zoneCode=s=>serverClock().short.formatToParts(s*1000).find(p=>p.type==='timeZoneName').value;
function dayZone(day){
  if(day===today())return zoneCode(data.updated);
  // Use local noon for a calendar date. Each individual event uses its own instant.
  const noon=Date.parse(day+'T12:00:00Z')/1000;
  const local=Date.parse(iso(noon).replace(' ','T')+'Z')/1000;
  return zoneCode(noon+(noon-local));
}
const label = day => new Date(day+'T00:00:00Z').toLocaleDateString(languageUI.locale(),{month:'short',day:'numeric',timeZone:'UTC'});
const ranges = Array.from(id('period').children);
let data, stamp, expanded = false, selected = null, stale = true;
const secureBytes=(p,key)=>counter(p,'bypass_'+key)+counter(p,'online_'+key);
function vector(p) {
  const local = p[0] || {};
  return [local.served || 0,(local.initial||0)+(local.updates||0)+(local.recovery||0)+(local.guides||0),
          secureBytes(p,'sent')+secureBytes(p,'received')];
}
function summary() {
  if (!data) return;
  const range = ranges.find(b=>b.getAttribute('aria-pressed')==='true');
  const key = range.dataset.range;
  const p = (key==='today' ? data.daily[today()] : data[key]) || {};
  const v = vector(p);
  ['delivered','downloaded','bypass'].forEach((name,i)=>size(name,v[i]));
  size('initial',(p[0]?.initial||0)+(p[0]?.guides||0));
  ['updates','recovery'].forEach(name=>size(name,p[0]?.[name]));
  ['received','sent'].forEach(name=>size(name,secureBytes(p,name)));
  id('rangeName').textContent = range.textContent;
  size('stored',data.resources.bytes);
  const localCount=p[0]?.local_links||0;
  id('links').textContent=integer(localCount);
  id('linkLabel').textContent=localRequestLabel(localCount);
  id('localLink').title=integer(data.daily[today()]?.[0]?.local_links)+' today ('+dayZone(today())+'). Open local requests in Network Activity.';
  if(data.resources.stores)id('files').title=data.resources.stores.map((v,i)=>(v.kind==='guides'?'Guides':v.kind==='downloads'?'Public downloads':['Original','Recovery','Updates','Devices'][i])+' '+integer(v.files)).join(' · ')+' files on disk';
  id('files').textContent = integer(data.resources.files)+(data.resources.files===1?' resource file':' resource files');
  publishedPorts(p);
}
const outcomes={running:'Running',pass_finished:'Completed',failed:'Failed',interrupted:'Interrupted',
  interrupted_restart:'Interrupted by restart',deferred:'Deferred'};
const cause=run=>({manual:'Manual',scheduled:'Automatic',recovery:'Background Recovery',retry:'Recovery Retry'})[run.trigger];
const fullPass=m=>m.current&&['manual','scheduled'].includes(m.current.trigger);
const dateTime=s=>iso(s)+' '+zoneCode(s);
function runClock(){
  const m=data?.maintenance;
  if(!m)return;
  const now=data.updated+(stale||data.status==='Stopped'||stamp==null?0:(performance.now()-stamp)/1000);
  const run=m.current||m.last;
  id('remaining').textContent=m.offline?'Disabled':fullPass(m)?'After this run':
    !m.due?'Awaiting schedule':m.due>now?'In '+duration(Math.ceil(m.due-now)):'Due';
  if(historyPoint())return;
  id('elapsed').textContent=run&&(run.finished||m.current)?duration((run.finished||now)-run.began):'—';
}
function historyPoint(){
  return shownDay&&(preview||selected)===shownDay.day?shownDay:null;
}
const transferSources={packages:'Packages',visuals:'Visual Assets',catalogs:'Catalog Checks',manifests:'Manifests',public_api:'Public API',discovery:'Discovery',scripts:'Scripts, Styles and Maps',assets:'Other Indexed Files',repairs:'Recovery Checks',other_bytes:'Other Downloads'};
const sourceHelp={
  public_api:'Product data, release notes and other public responses.',
  discovery:'Documents checked for links and dependencies.',
  assets:'Indexed images, fonts, media and other resources.',
  other_bytes:'Received bytes outside the listed categories.'
};
function transferLabels(run,transfers){
  const stamp=JSON.stringify(Object.keys(transferSources).map(k=>run?.[k]));
  if(transfers.dataset.revision===stamp)return;
  transfers.dataset.revision=stamp;
  transfers.replaceChildren();
  for(const [key,label] of Object.entries(transferSources)){
    if(!run?.[key])continue;
    const item=node('div'),cell=node('span');
    if(sourceHelp[key]){
      const help=node('button','source-key',label),note=node('span','source-note',sourceHelp[key]);
      note.id='help-'+key;
      help.type='button';help.setAttribute('aria-describedby',note.id);
      help.setAttribute('aria-expanded','false');
      help.addEventListener('click',()=>help.setAttribute('aria-expanded',String(help.getAttribute('aria-expanded')!=='true')));
      help.addEventListener('blur',()=>help.setAttribute('aria-expanded','false'));
      cell.append(help,note);
    }else cell.textContent=label;
    item.append(cell,node('b','',bytes(run[key])));transfers.append(item);
  }
}
function hourlyRuns(records){
  if(!records.length)return null;
  const audit=records.filter(r=>r.checked!=null).at(-1),result={...audit,count:records.length,
    incomplete:records.filter(r=>r.result!=='pass_finished').length,
    began:records[0].began,last_start:records.at(-1).began,
    duration:records.every(r=>r.finished!=null)?records.reduce((n,r)=>n+r.finished-r.began,0):null};
  result.suspended=records.filter(r=>r.finished!=null).at(-1)?.suspended;
  for(const key of ['bytes','updated','recovered','upstream_404','unchanged_bytes','not_modified',...Object.keys(transferSources)])
    result[key]=records.every(r=>r[key]!=null)?records.reduce((n,r)=>n+r[key],0):null;
  return result;
}
function runStamp(s){
  const local=iso(s);
  return label(local.slice(0,10))+' '+local.slice(11)+' '+zoneCode(s);
}
function maintenance(){
  const m=data?.maintenance;
  if(!m)return;
  const point=historyPoint(), run=point?point.summary:m.current||m.last, state=id('runState');
  id('nextRunKind').textContent=m.full_retry?'Full Maintenance Retry':'Next Automatic Run';
  if(point){
    state.textContent=run?integer(run.count)+(run.count===1?' run':' runs'):'No recorded runs';
    state.classList.toggle('warn',!!run?.incomplete);
    id('runLabel').textContent=point.hourly?'Selected hour':'Selected date';
    id('runDate').textContent=point.title+' · '+point.zone;
    id('runResult').textContent=run?.incomplete?integer(run.incomplete)+' incomplete':'';
    id('elapsed').textContent=run?.duration==null?'—':duration(run.duration);
    id('runEnd').textContent=run?'Last start · '+runStamp(run.last_start):'';
  }else{
    state.textContent=m.offline?'Offline mode':m.current?cause(run)+' · Running':m.queued?'Manual run queued':
        m.last?outcomes[m.last.result]:m.due?'Idle':'Awaiting schedule';
    state.classList.toggle('warn',!!(!m.offline&&!m.current&&m.last&&m.last.result!=='pass_finished'));
    id('runLabel').textContent=m.current?'Current run':'Latest run';
    id('runDate').textContent=run?runStamp(run.began):'No runs recorded';
    id('runResult').textContent=run?cause(run)+' · '+outcomes[run.result]:'';
    id('runEnd').textContent=run?.finished?'Ended '+runStamp(run.finished):'';
  }
  id('due').textContent=m.due&&!fullPass(m)?runStamp(m.due):'';
  const paused=point?run?.suspended:data.resources?.suspended;
  id('pausedLabel').textContent=point?'Suspended at end':'Suspended Now';
  id('suspended').parentElement.title=point?'Last completed measurement in the selected period. Older runs may have no snapshot.':'Resources currently paused after repeated failures.';
  id('suspended').textContent=paused==null?'—':integer(paused);
  const detailBox=id('transferDetail'), transfers=id('transferSources');
  const measured=run?.other_bytes!=null;
  detailBox.hidden=run?.bytes==null;
  transferLabels(run,transfers);
  id('resultPeriod').textContent=id('runLabel').textContent+' · '+id('runDate').textContent+' · '+state.textContent;
  id('resultBytes').textContent=run?.bytes==null?'':bytes(run.bytes);
  const bar=id('compareBar');
  bar.hidden=!measured||!run?.bytes||run.unchanged_bytes==null;
  if(!bar.hidden){bar.max=run.bytes;bar.value=run.unchanged_bytes;}
  id('transferNote').textContent=measured?
    'Verified unchanged bodies · '+(run.unchanged_bytes==null?'—':bytes(run.unchanged_bytes))+
    (bar.hidden?'':' · '+Math.round(100*bar.value/bar.max)+'%')+' · HTTP 304 · '+(run.not_modified==null?'—':integer(run.not_modified)):
    'No source breakdown was recorded for this period.';
  const reasons=data.resources?.suspension_reasons,box=id('recoveryCauses'),rows=id('recoveryReasons');
  box.hidden=!(Array.isArray(reasons)&&reasons.length>0&&reasons.every(x=>typeof x?.reason==='string'&&Number.isInteger(x.count)&&x.count>0)&&
    reasons.reduce((s,x)=>s+x.count,0)===data.resources.suspended);
  if(!box.hidden){
    const stamp=JSON.stringify(reasons);
    if(rows.dataset.revision!==stamp){
      rows.dataset.revision=stamp;
      id('recoveryCauseTotal').textContent='· '+integer(data.resources.suspended);
      rows.replaceChildren();
      for(const item of reasons){
        const line=node('div');
        line.append(node('span','',item.reason.replace(/\b[a-z]/g,c=>c.toUpperCase())),node('b','',integer(item.count)));
        rows.append(line);
      }
    }
  }else {rows.replaceChildren();rows.dataset.revision='';}
  for(const [key,field] of [['checked','checked'],['updated','activated'],['recovered','recovered'],['upstream_404','upstream404']])
    id(field).textContent=run?.[key]==null?'—':integer(run[key]);
  if(run?.bytes!=null)size('runBytes',run.bytes);
  else {id('runBytes').textContent='—';id('runBytes').removeAttribute('title');}
  const notes=[];

  if(!point&&m.current&&m.last)notes.push('Last run · '+cause(m.last)+' · '+outcomes[m.last.result]+' · '+runStamp(m.last.began));
  if(!point&&m.full_retry&&!m.offline)notes.push('Full maintenance did not finish. The retry timer is separate from individual resource recovery.');
  if(!point&&m.current&&m.queued)notes.push('A manual run is queued.');
  if(run?.verified_recovery!=null)notes.push('Verified Records · '+integer(run.verified_indexes)+' index entries · '+integer(run.verified_archives)+' archives · '+integer(run.verified_recovery)+' recovery records');
  else if(run&&run.bytes==null)notes.push('Some measurements were not recorded.');
  id('measureLabel').textContent=notes.join('  ');
  id('showResults').disabled=detailBox.hidden&&box.hidden&&!notes.length;
  runClock();
}
''' + farm_transfers.SCRIPT + farm_activity.SCRIPT + farm_layout.SCRIPT + farm_backup_panel.SCRIPT + farm_access.SCRIPT + device_panel.SCRIPT + portal_settings.SCRIPT + r'''
id('showResults').addEventListener('click',()=>id('maintenanceResults').showModal());
id('closeResults').addEventListener('click',()=>id('maintenanceResults').close());
function welcome(auto=false){
  const key='razer.dataFarm.hideWelcome',box=id('hideWelcome'),dialog=id('welcome');
  try{box.checked=localStorage.getItem(key)==='1';}catch{}
  if(auto&&box.checked)return;
  dialog.showModal();
  box.onchange=()=>{try{localStorage.setItem(key,box.checked?'1':'0');}catch{}};
}
id('openWelcome').addEventListener('click',()=>{
  id('hostPanel').close();
  welcome();
});
id('welcomeLanguage').addEventListener('click',languageUI.choose);
ranges.forEach(button=>button.addEventListener('click',()=>{
  ranges.forEach(b=>b.setAttribute('aria-pressed',String(b===button)));
  summary();
}));
window.addEventListener('resize',graph);
function tick() {
  if (!data || !data.started) return;
  runClock();
  id('up').textContent = duration(data.updated-data.started+(stale||data.status==='Stopped'?0:(performance.now()-stamp)/1000));
}
async function update() {
  const controller = new AbortController();
  const timer = setTimeout(()=>controller.abort(),6000);
  try {
    const version=layoutGeneration;
    const response=await protectedFetch('/data-farm.json',{signal:controller.signal});
    if (!response.ok) throw Error();
    const report = await response.json();
    if(leaving)return;
    if(version===layoutGeneration)applyLayout(report.layout);
    if (!data||data.updated!==report.updated) stamp = performance.now();
    if (performance.now()-stamp>20000) throw Error();
    if(data&&(data.started!==report.started||data.history_revision!==report.history_revision)){
      if(loading)loading.abort();
      archive=loading=selected=preview=null;clearActivityDay();
      menuSpan='';
    }
    id('releaseLink').hidden=!report.update_available;
    id('previousStats').hidden=!report.has_previous;
    data=report;
    stale=false;
    id('mode').textContent = data.mode==='bypass'?'Oh Snap!':data.mode.charAt(0).toUpperCase()+data.mode.slice(1);
    id('updated').textContent = 'Updated '+dateTime(data.updated);
    id('message').hidden = true;
    id('status').textContent = data.status;
    id('status').classList.toggle('wait',data.status!=='Running');
    tick();summary();graph();events();
    if(id('hostPanel').open)id('hostPanel').dispatchEvent(new Event('farm-refresh'));
  } catch (e) {
    if(leaving)return;
    stale = true;
    id('status').textContent = data?'Reconnecting':'Waiting for report';
    id('status').classList.add('wait');
    id('message').textContent = data?'Showing the last available report. Retrying automatically.':'The first report is unavailable. Retrying automatically.';
    id('message').hidden = false;
  } finally {
    clearTimeout(timer);
    if(!leaving)setTimeout(update,5000);
  }
}
startSession();
languageUI.start(()=>{
  selectMonth();
  menuSpan="";if(data){summary();graph();}
});
})();'''
