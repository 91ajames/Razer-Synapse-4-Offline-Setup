"""Original seasonal artwork for Data Farm. All artwork and theme settings stay local."""

# Month, scene title, interface palette, landscape palette (RGB, in field order).
_FIELDS = ('sky halo surface edge seasonal-accent dusk horizon ridge ice hills field ground '
           'pine forest roof leaves highlight').split()
MONTHS = (
    ('January','New Year snow',
     '081528 183963 112944 2b4968 94ddff 101837 517bc4 526897 c9e5ff 273e6b 8dabd5 c5dcff 162f52 101f40 d9eeff 8cbcec e0f5ff'),
    ('February','Valentine snow',
     '201220 52233f 351e33 603752 ffa7c5 351936 cf688a 855172 f5c3d8 593356 c98aa9 f6ccdc 572b4e 311d39 ffe0ee fe91b7 ffe9ee'),
    ('March','First green',
     '071c20 174438 0e2c2c 27514c 8ce9bc 114250 81c8a7 427f78 d4ebe2 285c55 67a675 acce91 1b574a 133a36 648085 56a755 c3ed7a'),
    ('April','Spring showers',
     '0c1a29 2b3d62 152840 34516b 98e0f7 1a385d 809ac0 506f94 b9d1e3 37577a 6b9f93 76b29a 1f5258 1a344d 4e657f 8b7ac3 dabdff'),
    ('May','Apple blossoms',
     '101c21 314449 172e30 385453 b6edb2 356077 f8bdaa 61888b f8daca 376667 77b781 acd887 276858 18433d a85c4c d57894 ffd5db'),
    ('June','Firefly nights',
     '071b27 133d51 102c3e 2b5265 8ce7d0 101f48 467d99 32597c 7892ae 244867 44867c 70aa7e 12534b 0b353e 4d5675 347657 82b466'),
    ('July','Summer fireworks',
     '0b142c 263764 162343 364a76 9bceff 0f1641 624c95 4b5388 8586ba 323662 446c76 6b998e 21455f 182342 9d4a54 256168 53a593'),
    ('August','Sunflower fields',
     '211915 563921 34261b 5c4233 ffd884 85435a ffa95a ad6253 f8b587 75464b b98948 e4bb62 635632 383829 bd6040 758238 b7c259'),
    ('September','Apple harvest',
     '1c1918 4a3226 2d2521 574335 f3c391 553950 ee9255 995754 eeb08a 664140 9c7748 d2a15c 594932 34312a 934133 bd4b33 f59a48'),
    ('October','Pumpkin moon',
     '171224 3a2557 261d38 4d3862 ffb77e 261738 995584 744974 d59fbe 4b315b 775467 965c50 422747 271c39 794356 b94c32 ff933d'),
    ('November','Golden dusk',
     '19171e 463338 2b242c 524048 f7c799 483953 de8663 95585a e3ab8a 5c3c49 9b6a4e c49058 493435 302333 814938 9e402d e39437'),
    ('December','Christmas lights',
     '091626 12324a 102438 243c50 80e3c9 0f2441 276072 477388 b0d9dd 245068 7aadbd c0e2e4 123e52 0d3446 d6f1ec 286152 75a56f'),
)


def _palette(number, palette):
    colors = ';'.join('--'+key+':#'+value for key,value in zip(_FIELDS,palette.split(),strict=True))
    selector = 'html[data-month="'+str(number)+'"]'
    return (selector+'{'+colors+'}\n'+selector+' .seasonal[data-for~="'+str(number)+'"]{display:inline}\n')


SPECIAL = {
    'razer': ('Razer', '060907 142d1b 0e1813 274334 72fa58'),
    'tea': ('Uncle Iroh — Jasmine Tea', '101e1a 3a4630 1b3029 455844 f4c57c'),
}

STYLE = ''.join(_palette(i,palette) for i,(_,_,palette) in enumerate(MONTHS,1)) + r'''
.seasonal{display:none}
html[data-month="razer"]{--mint:#70f45d;--blue:#8ed9fe;--ink:#eefbf2}
html[data-month="tea"]{--mint:#afe1ad;--gold:#ffd28c;--ink:#fff8e1;--blue:#9edac9}
html[data-month="tea"] #welcome,html[data-month="razer"] #welcome{background:radial-gradient(ellipse at 95% 0%,var(--halo),transparent 58%),var(--sky)}
html:is([data-month="tea"],[data-month="razer"]) .hero{border-color:var(--edge)}
html:is([data-month="tea"],[data-month="razer"]) .calendar-art{display:none}
body{background-image:radial-gradient(ellipse at 75% 2%,var(--halo) 0,transparent 42%)}
article{background:var(--surface);background:linear-gradient(110deg,color-mix(in srgb,var(--surface),white 2%),var(--surface))}
.hero{background:linear-gradient(115deg,var(--surface),var(--halo));border-color:var(--edge)}
.hero p,.card .row,.summary strong span,td:first-child{color:var(--ink)}
.button,.segment button[aria-pressed=true]{background:var(--halo);border-color:var(--edge)}
.button:hover{background:var(--surface);border-color:var(--seasonal-accent)}
select{background:var(--surface);border-color:var(--edge);color:var(--ink)}
.segment{background:var(--sky)}
.track{background:var(--edge)}
.brand svg{stroke:var(--seasonal-accent)}
.status:not(.wait),#serviceLink svg,#postCount{color:var(--seasonal-accent)}
html:not([data-month="12"]){--dim:#c0c7d6}
.scene-setting{display:flex;align-items:center;justify-content:center;flex-wrap:wrap;gap:12px;padding:14px 0 4px}
.scene-setting label{display:flex;align-items:center;gap:8px;font-size:14px;font-weight:550}
.scene-setting svg{color:var(--seasonal-accent)}.scene-setting select{max-width:100%;min-width:230px;padding:8px 12px}
#serviceLink{border-color:color-mix(in srgb,var(--seasonal-accent) 50%,var(--sky))}
@media(max-width:970px){.copy{background:linear-gradient(90deg,var(--surface),transparent)}}
@media(max-width:620px){.copy{background:linear-gradient(var(--surface),transparent)}.scene-setting{padding-top:8px}.hero svg.land{height:53%}}
'''

for key, (_, palette) in SPECIAL.items():
    colors = ';'.join('--'+name+':#'+v for name,v in zip(_FIELDS[:5],palette.split(),strict=True))
    STYLE += f'html[data-month="{key}"]{{{colors}}}html[data-month="{key}"] .seasonal[data-for="{key}"]{{display:inline}}\n'

PICKER = ('''<div class="scene-setting"><label for="theme"><svg width="18" height="18" aria-hidden="true" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.7" fill="none" stroke-linecap="round"><rect x="3" y="5" width="18" height="16" rx="3"/><path d="M7 3v5m10-5v5M3 11h18m-14 4h2m3 0h2m3 0h.1"/></svg><span class="sr-only">Theme</span></label>
<select id="theme" title="Automatic follows this browser’s local calendar. A selection is remembered for this site."><option value="auto">Automatic · Current Month</option>'''
          + ''.join(f'<option value="{i}">{month} · {name.title()}</option>'
                    for i,(month,name,_) in enumerate(MONTHS,1))
          + ''.join(f'<option value="{key}">{title}</option>' for key,(title,_) in SPECIAL.items())
          + '</select></div>')

# Theme selection follows the viewer's calendar independently of reporting.
SCRIPT = r'''
const theme=id('theme'), themeKey='razer.dataFarm.month';
const validTheme = value => /^(?:[1-9]|1[0-2]|razer|tea)$/.test(value);
function selectMonth(){
  const current = new Date().getMonth()+1;
  const value = validTheme(theme.value) ? theme.value : String(current);
  if (document.documentElement.dataset.month!==value) document.documentElement.dataset.month=value;
  const label=languageUI.monthLabel(current);
  if (theme.options[0].textContent!==label) theme.options[0].textContent=label;
}
try {
  const saved=localStorage.getItem(themeKey);
  theme.value=validTheme(saved)?saved:'auto';
} catch {theme.value='auto';}
theme.addEventListener('change',()=>{
  selectMonth();
  try {
    if (validTheme(theme.value)) localStorage.setItem(themeKey,theme.value);
    else localStorage.removeItem(themeKey);
  } catch {} // Storage can be disabled. The selection still works for this tab.
});
selectMonth();
setInterval(selectMonth,60000);
document.addEventListener('visibilitychange',selectMonth);
'''

LANDSCAPE = r'''<svg class="land" viewBox="0 0 800 214" preserveAspectRatio="xMaxYMax slice" aria-hidden="true">
<defs>
<linearGradient id="night" x2="0" y2="1"><stop stop-color="var(--dusk)"/><stop offset=".68" stop-color="var(--horizon)"/><stop offset="1" stop-color="var(--horizon)"/></linearGradient>
<linearGradient id="fade"><stop stop-color="white" stop-opacity="0"/><stop offset=".47" stop-color="white"/></linearGradient>
<mask id="edge"><rect width="800" height="214" fill="url(#fade)"/></mask>
<radialGradient id="shine"><stop stop-color="#fff0ca" stop-opacity=".6"/><stop offset="1" stop-color="#fff0ca" stop-opacity="0"/></radialGradient>
<pattern id="flakes" width="149" height="88" patternUnits="userSpaceOnUse"><g fill="#eff8ff"><circle cx="17" cy="15" r="1.1"/><circle cx="71" cy="65" r=".85"/><circle cx="35" cy="39" r="1.3"/><circle cx="86" cy="19" r=".68"/><circle cx="124" cy="54" r="1"/><circle cx="133" cy="21" r="1.4"/><circle cx="101" cy="74" r=".8"/></g></pattern>
<g id="fir"><path d="M0 0l-13 27 6-2-14 22 9-2-15 21 11-2-16 23q32 8 64 0L16 64l11 2-15-21 9 2L7 25l6 2Z"/><path class="seasonal" data-for="1 2 12" d="M0 1l-13 26 6-2L0 12l11 14ZM-8 29l-13 18 10-3 5-7 7 2-1-3Zm-6 22-13 15 10-2 9-10Zm-3 20-15 16 12-2 9-13Z" fill="#b5e4e8" opacity=".58"/></g>
<g id="star" fill="#fff0bf"><path d="M0-6L1.4-1.4 6 0 1.4 1.4 0 6-1.4 1.4-6 0-1.4-1.4Z"/></g>
<g id="burst" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><path d="M0-7V-31M0 7V28M-7 0H-33M7 0H33M6-6l17-17M-6 6l-17 17M-6-6l-16-16M6 6l16 16"/><path d="M0-13V-42M0 13V39M-13 0H-39M13 0H40M10-10l19-19M-10 10l-20 20M-10-10l-19-19M10 10l18 18" transform="rotate(22.5)" stroke-dasharray="11 4 2 7 1"/><circle r="4" fill="currentColor" opacity=".7"/></g>
<g id="heart"><path d="M0 14C-22-1-10-17 0-6C10-17 22-1 0 14" fill="currentColor"/><path d="M-8-3q1-4 4-3" stroke="white" stroke-width="1.8" stroke-linecap="round" fill="none" opacity=".7"/></g>
<g id="bird"><path d="M-11-3Q-3-5 0 2Q4-5 11-4" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/></g>
<g id="cloud"><path d="M-46 4a14 14 0 0 1 20-13a24 24 0 0 1 45-5a17 17 0 0 1 24 8q13 0 13 10Z" fill="currentColor"/></g>
<g id="tree"><path d="M-5 94l4-71h2l5 71M0 55l-26-25 27 18 26-20-27 28" fill="#533541"/>
<path d="M-34 52Q-54 45-41 28Q-46 10-28 8Q-22-12-3-6Q17-16 26 3Q51 3 44 28Q55 52 30 54Q15 72-3 58Q-20 70-34 52" fill="var(--leaves)"/>
<path d="M-42 31Q-47 10-27 8Q-22-12-3-6Q16-16 26 3Q38 3 42 13Q26 7 20 18Q8 24 2 15Q-7 35-25 25Q-38 18-42 31" fill="var(--highlight)"/>
<path d="M-32 33l9 6m33-5 4-4m14 11 5-4m-54-23 4-4" stroke="var(--highlight)" stroke-width="4" stroke-linecap="round"/></g>
<g id="flower"><g fill="currentColor"><circle cx="-5" r="4"/><circle cx="5" r="4"/><circle cy="-5" r="4"/><circle cy="5" r="4"/></g><circle r="3.4" fill="#ffce62"/></g>
<g id="blossoms" color="#ffedeb"><use href="#flower" x="-22" y="14"/><use href="#flower" transform="translate(18 33) scale(.74)"/><use href="#flower" transform="translate(5 4) scale(.6)"/><use href="#flower" transform="translate(-12 46) scale(.55)"/><use href="#flower" transform="translate(35 16) scale(.5)"/></g>
<g id="apple"><circle r="6.5" fill="#bd2832"/><circle cx="-1" cy="-1" r="5.5" fill="#fa5841"/><path d="M0-5q-4-7 4-8" fill="none" stroke="#623529" stroke-width="2"/><path d="M0-6q3-9 11-5Q7-4 0-6" fill="#cde37a"/><circle cx="-3" cy="-2" r="1.4" fill="#ffe8b0"/></g>
<g id="fruit"><use href="#apple" x="-22" y="15"/><use href="#apple" x="16" y="20"/><use href="#apple" x="-7" y="48"/><use href="#apple" x="29" y="42"/></g>
<g id="bat" fill="#211634"><path d="M-24-9Q-11-11-4-2l1-6 3 4 3-4 1 6Q13-12 24-9Q15-3 17 3Q8-1 5 7Q2 5 0 12Q-2 5-6 7Q-8-1-17 3Q-15-3-24-9"/></g>
<g id="pumpkin"><path d="M1-15q-5-9 3-12" fill="none" stroke="#538246" stroke-width="5"/>
<ellipse rx="25" ry="18" fill="#ca531e"/><ellipse rx="18" ry="19" fill="#f68628"/><ellipse rx="10" ry="19" fill="#ff9e36"/></g>
<g id="lantern"><use href="#pumpkin"/><path d="M-16-4l7-7 3 9M6-2l3-9 7 7M-16 3l7 2 3 4 3-3h7v4h4V5l8-2Q2 23-16 3" fill="#692642"/><path d="M-12-5l3-3 1 4M8-4l1-4 3 3M-10 8q8 6 19 1Q0 16-10 8" fill="#fff0a3"/></g>
<g id="sunflower"><path d="M0 0V55M0 35q-21 1-19-16Q-3 19 0 35M0 25Q3 9 18 11Q15 26 0 25" stroke="#526328" stroke-width="3" fill="#81913b"/>
<use href="#flower" transform="scale(1.9)" color="#ffa01a"/><use href="#flower" transform="rotate(45) scale(1.8)" color="#ffdc49"/><circle r="8" fill="#753f20"/><circle r="5" fill="#995527"/></g>
<g id="butterfly"><path d="M0 3Q-27-4-15-15Q-7-17 0-3Q9-20 17-13Q22-4 3 3Q16 6 9 12Q4 14 0 6Q-8 15-11 10Q-15 4 0 3" fill="currentColor"/><path d="M0 6v-8l5-6M0-2l-5-6" stroke="#473552" fill="none" stroke-width="2"/></g>
<g id="leaf"><path d="M-12 2Q-3-12 13-4Q9 7-12 2" fill="currentColor"/><path d="M-14 3L6-2" stroke="#8a4215"/></g>
<g id="wheat"><path d="M0 4v48" stroke="#dda54a" stroke-width="2"/><path d="M0 6Q-6-4 0-12Q7-5 0 6M0 15Q-10 12-9 1Q0 4 0 15Q1 3 10 1Q9 11 0 15M0 26Q-10 23-9 13Q0 16 0 26Q2 14 10 12Q8 24 0 26" fill="#ffd486"/></g>
<g id="glow"><circle r="14" fill="url(#shine)" opacity=".8"/><circle r="2.1" fill="#ffef79"/></g>
<pattern id="rain" width="42" height="54" patternUnits="userSpaceOnUse"><path d="M8 9l-4 12M30 28l-3 9M22 6l-2 6" stroke="#d1efff" stroke-width="1.3" stroke-linecap="round"/></pattern>
</defs>
<g class="calendar-art" mask="url(#edge)"><rect width="800" height="214" fill="url(#night)"/>
<circle cx="570" cy="62" r="80" fill="url(#shine)"/><circle cx="570" cy="62" r="26" fill="#fff1cf"/>
<g class="seasonal" data-for="1 2 6 7 10 12"><rect width="800" height="170" fill="url(#flakes)" opacity=".75"/>
<use href="#star" x="640" y="33"/><use href="#star" x="302" y="46"/><use href="#star" x="505" y="70"/></g>
<g class="seasonal" data-for="1"><path d="M100 0H549Q453 19 542 52Q470 13 382 47Q346 65 240 28" fill="#12b7c0" opacity=".26"/>
<use href="#burst" transform="translate(457 47) scale(1.03)" color="#ffe789"/><use href="#burst" transform="translate(354 64) scale(.72)" color="#85f8ff"/><use href="#burst" transform="translate(688 55) scale(.9)" color="#d8abff"/>
<g transform="translate(570 62)" fill="none" stroke="#36578e"><circle r="22" stroke-width="2"/><circle r="18" stroke-width="3.6" stroke-dasharray="1.25 8.17"/><path d="M-6-11L0 0V-16" stroke-linecap="round" stroke-width="2.5"/><circle r="2.2" fill="#36578e"/></g></g>
<g class="seasonal" data-for="2"><use href="#heart" transform="translate(333 38) rotate(-14) scale(.8)" color="#ffb2cb"/><use href="#heart" transform="translate(665 58) rotate(9) scale(.64)" color="#ffc8d9"/><use href="#heart" transform="translate(504 22) rotate(16) scale(.47)" color="#f684a1"/></g>
<g class="seasonal" data-for="3"><g fill="none" stroke-width="9" opacity=".85">
<path d="M299 140a116 116 0 1 1 232 0" stroke="#fa8c72"/><path d="M308 140a107 107 0 1 1 214 0" stroke="#ffce6a"/>
<path d="M317 140a98 98 0 1 1 196 0" stroke="#86eab7"/><path d="M326 140a89 89 0 1 1 178 0" stroke="#85c6e8"/></g>
<use href="#cloud" x="345" y="89" color="#c2edeb"/><use href="#cloud" transform="translate(515 102) scale(.72)" color="#ddf5d9"/></g>
<g class="seasonal" data-for="4" color="#a1bedd"><use href="#cloud" transform="translate(423 57) scale(1.46)"/><use href="#cloud" x="545" y="75" color="#d6e4ea"/><use href="#cloud" transform="translate(633 29) scale(.93)"/><use href="#cloud" transform="translate(311 41) scale(.6)" color="#d6e4ea"/></g>
<g class="seasonal" data-for="3 5 8 9 11" color="#392f45"><use href="#bird" x="630" y="45"/><use href="#bird" transform="translate(652 34) scale(.72)"/><use href="#bird" transform="translate(675 29) scale(.48)"/></g>
<g class="seasonal" data-for="5 9" color="#fff0d9" opacity=".7"><use href="#cloud" transform="translate(393 54) scale(.77)"/><use href="#cloud" transform="translate(495 36) scale(.44)"/></g>
<g class="seasonal" data-for="6"><path d="M570 9L523 32l-26 8 32-17Z" fill="#fff4c9" opacity=".64"/><use href="#star" x="497" y="40"/><use href="#star" x="375" y="35"/><use href="#star" x="661" y="71"/></g>
<g class="seasonal" data-for="7"><use href="#burst" transform="translate(392 56) scale(1.28)" color="#ff6a86"/><use href="#burst" transform="translate(473 42) scale(.8)" color="#8deaff"/><use href="#burst" transform="translate(680 50) scale(.97)" color="#ffdc92"/><use href="#burst" transform="translate(520 74) scale(.57)" color="white"/></g>
<g class="seasonal" data-for="8"><g transform="translate(448 46) rotate(7)">
<path fill="#e55d39" d="M-28 0a28 28 0 1 1 56 0Q28 20 9 33H-9Q-28 20-28 0"/>
<path fill="#fff0b3" d="M-9 33Q-39-27 0-28Q39-27 9 33Z"/><path d="M0-28Q17-24 4 33h-8Q-17-24 0-28" fill="#fdad2e"/>
<path d="M-8 33l3 10M8 33L5 43" stroke="#78403e" stroke-width="2"/><path d="M-7 41H7L5 50H-5Z" fill="#673530"/></g></g>
<g class="seasonal" data-for="10"><use href="#bat" transform="translate(408 48) rotate(-17)"/><use href="#bat" transform="translate(460 31) rotate(12) scale(.68)"/><use href="#bat" transform="translate(567 64) rotate(-12) scale(.8)"/><use href="#bat" transform="translate(675 59) rotate(25) scale(.53)"/></g>
<g class="seasonal" data-for="11" color="#482739"><use href="#bird" transform="translate(447 39) scale(1.55)"/><use href="#bird" x="410" y="55"/><use href="#bird" x="477" y="57"/><use href="#bird" transform="translate(372 67) scale(.74)"/><use href="#bird" transform="translate(506 69) scale(.7)"/></g>
<g class="seasonal" data-for="12"><use href="#burst" transform="translate(378 60) scale(.92)" color="#fdb47f"/><use href="#burst" transform="translate(433 37) scale(.5)" color="#86f0d3"/></g>
<path fill="var(--ridge)" d="M0 158L160 81l54 43 52-21 58 37 99-73 66 47 53-27 84 43 102-76 72 38v122H0Z"/>
<path fill="var(--ice)" d="M330 136l93-69 66 47-46-21-4 8-17-13-24 25 5-13Zm155-19 57-30 53 27-52-17-16 11-2-5Zm163-4 80-59 72 38-60-17 14 15-29-18-24 21 5-11Z"/>
<path d="M0 160L231 97l78 40 37-17 54 21 91-36 93 33 50-23 42 11 124-39v127H0Z" fill="var(--hills)"/>
<path d="M0 169Q210 116 385 153T800 130V214H0" fill="var(--field)"/>
<g fill="var(--pine)"><use href="#fir" transform="translate(305 107) scale(.68)"/><use href="#fir" transform="translate(339 119) scale(.55)"/><use href="#fir" transform="translate(404 106) scale(.65)"/><use href="#fir" transform="translate(437 124) scale(.44)"/><use href="#fir" transform="translate(662 82) scale(.95)"/><use href="#fir" transform="translate(697 93) scale(.76)"/><use href="#fir" transform="translate(727 66) scale(1.04)"/></g>
<path d="M0 184Q188 145 320 170T638 156T800 143v71H0" fill="var(--ground)"/>
<path d="M535 177v-37l32-28 36 30v35Z" fill="#7d3842"/><path d="M602 141h44v35h-44z" fill="#4e3341"/><path d="M617 107h10v25h-10z" fill="#612e37"/><path d="M615 106h14" stroke="#f9fbef" stroke-width="5"/><path class="seasonal" data-for="1 2 3 9 10 11 12" d="M622 100c-19-12 24-16-1-29-8-5-12-8-5-19" stroke="#dbe8ed" stroke-width="4" fill="none" opacity=".32" stroke-linecap="round"/>
<path fill="var(--roof)" d="M564 111h57l34 33h-57Z"/><path d="M529 145l38-34 37 34" stroke="#fff6e6" stroke-linejoin="round" stroke-width="7" fill="none"/>
<g fill="#ffcd72"><path d="M544 149h11v13h-11zm33 0h12v13h-12zm38 0h20v14h-20z"/><circle cx="567" cy="136" r="5"/><rect x="561" y="153" width="11" height="24" rx="2"/></g>
<path stroke="#634143" stroke-width="1.5" d="M544 155h11m22 0h12m26 1h20m-10-7v14m-76-14v13m34-13v13"/>
<path d="M0 174Q340 159 529 177Q645 179 800 147V214H0" fill="var(--field)"/>
<path d="M565 176q43 10-2 17t8 21h52q-67-11-38-16t-14-22" fill="#f5d9aa" opacity=".8"/>
<g fill="var(--forest)"><use href="#fir" transform="translate(247 83) scale(1.27)"/><use href="#fir" transform="translate(292 125) scale(.8)"/><use href="#fir" transform="translate(496 118) scale(.79)"/><use href="#fir" transform="translate(707 100) scale(1.04)"/><use href="#fir" transform="translate(758 41) scale(1.64)"/><use href="#fir" transform="translate(798 81) scale(1.4)"/></g>
<g class="seasonal" data-for="1 2 12"><use href="#fir" transform="translate(462 78) scale(1.18)" fill="var(--forest)"/></g>
<g class="seasonal" data-for="1 2"><path d="M370 150q13 3 37 0l-6 39h-22Z" fill="#f9fbff"/><circle cx="387" cy="148" r="16" fill="#e6f7ff"/><circle cx="387" cy="173" r="21" fill="#e6f7ff"/><path d="M375 136h23l-2-14h-18Z" fill="#26365e"/><path d="M370 136h34" stroke="#26365e" stroke-width="4"/><path d="M373 158q15 6 28 0m-6 3 5 16" fill="none" stroke="#ed5265" stroke-width="6"/><path d="M389 148l14 2-14 3" fill="#ef832a"/><circle cx="383" cy="145" r="1.6"/><circle cx="392" cy="145" r="1.6"/><circle cx="386" cy="173" r="2"/></g>
<g class="seasonal" data-for="2"><path d="M414 169Q455 118 419 68M414 169Q424 122 464 52M414 169Q414 115 378 90" fill="none" stroke="#fff1de" stroke-width="1.3"/><use href="#heart" transform="translate(416 48) rotate(-10) scale(1.86)" color="#fa526e"/><use href="#heart" transform="translate(468 34) rotate(12) scale(1.24)" color="#ffb3d7"/><use href="#heart" transform="translate(376 80) rotate(-17) scale(1.02)" color="#ff90b3"/><use href="#heart" transform="translate(567 136) scale(.78)" color="#ff6592"/></g>
<g class="seasonal" data-for="3 4 5 6 7 8 9 10 11"><use href="#tree" transform="translate(454 93) scale(.97)"/><use href="#tree" transform="translate(736 67) scale(1.25)"/><use href="#tree" transform="translate(308 109) scale(.72)"/></g>
<g class="seasonal" data-for="3"><g transform="translate(380 150) rotate(-12)"><path d="M0 1q-3 26-15 38" stroke="#20653d" stroke-width="4" fill="none"/>
<g color="#83ed77"><use href="#heart" transform="translate(0 -14) scale(1.18)"/><use href="#heart" transform="translate(-15 0) rotate(-90) scale(1.18)"/><use href="#heart" transform="translate(15 0) rotate(90) scale(1.18)"/></g></g></g>
<g class="seasonal" data-for="4"><path d="M367 189q26-7 60 0q-26 10-60 0M642 183q19-7 37 0q-17 8-37 0" fill="#acdade"/>
<g transform="translate(381 143) rotate(14)"><path d="M0-29V36Q0 48 10 38" stroke="#583d43" stroke-width="3" fill="none"/>
<path d="M-36 4Q0-53 36 4Q26-2 14 5Q0 0-14 5Q-23-2-36 4" fill="#ff8374"/><path d="M-14 5Q0-54 14 5Q0 0-14 5" fill="#ffda77"/></g><rect width="800" height="214" fill="url(#rain)" opacity=".44"/></g>
<g class="seasonal" data-for="5"><use href="#blossoms" transform="translate(454 93) scale(.97)"/><use href="#blossoms" transform="translate(736 67) scale(1.25)"/>
<use href="#blossoms" transform="translate(308 109) scale(.72)"/><use href="#butterfly" transform="translate(382 89) rotate(17) scale(.97)" color="#ffb243"/><use href="#butterfly" transform="translate(494 63) rotate(-15) scale(.61)" color="#ff87be"/></g>
<g class="seasonal" data-for="3 4 5"><use href="#flower" x="516" y="189" color="#fffde8"/><use href="#flower" x="665" y="183" color="#fafbfc"/><use href="#flower" x="685" y="175" color="#ff937a"/><use href="#flower" transform="translate(486 184) scale(.72)" color="#fec3ca"/><use href="#flower" transform="translate(342 174) scale(.7)" color="#f8f8ff"/><use href="#flower" transform="translate(535 184) scale(.55)" color="white"/></g>
<g class="seasonal" data-for="6"><path d="M307 121q125-45 239-8M645 118q52 26 92-16" stroke="#13283f" stroke-width="2" fill="none"/>
<g fill="#ffda74"><path d="M337 111v9h10v-12m36-7v14h12V99m38-2v14h12V97m35 4v12h10v-10m23 1v13h11v-9m139 17v11h10v-10m22-2v11h10v-14"/></g>
<use href="#glow" x="341" y="116"/><use href="#glow" x="388" y="109"/><use href="#glow" x="438" y="105"/><use href="#glow" x="484" y="107"/><use href="#glow" x="516" y="113"/><use href="#glow" x="667" y="131"/><use href="#glow" x="701" y="127"/>
<use href="#glow" x="362" y="152"/><use href="#glow" x="413" y="178"/><use href="#glow" x="464" y="167"/><use href="#glow" x="519" y="186"/><use href="#glow" x="693" y="156"/><use href="#glow" x="752" y="139"/></g>
<g class="seasonal" data-for="7"><path d="M339 109q106 58 193 9M643 119q61 25 100-13" stroke="#faedd5" stroke-width="1.5" fill="none"/><path d="M351 115l18 8-17 13M410 135l18 1-10 17M472 134l18-3-5 20M658 124l18 1-11 16M714 122l18-8-2 20" fill="#fc5063"/><path d="M371 124l18 6-15 13M430 136h20l-10 18M492 130l18-4-5 19M677 125h18l-10 15" fill="white"/><path d="M390 130l18 4-14 14M451 136l19-2-7 19M696 125l17-3-5 18" fill="#3289ff"/></g>
<g class="seasonal" data-for="8"><use href="#sunflower" x="385" y="132"/><use href="#sunflower" transform="translate(347 151) scale(.75)"/><use href="#sunflower" transform="translate(414 158) scale(.8)"/><use href="#sunflower" transform="translate(504 164) scale(.66)"/><use href="#sunflower" transform="translate(673 147) scale(.86)"/><use href="#sunflower" transform="translate(701 125) scale(1.04)"/></g>
<g class="seasonal" data-for="9"><use href="#fruit" x="454" y="93"/><use href="#fruit" transform="translate(736 67) scale(1.25)"/>
<use href="#apple" x="386" y="165"/><use href="#apple" x="401" y="166"/><use href="#apple" x="393" y="154"/><path d="M371 166h46l-5 20h-37z" fill="#d79342" stroke="#5e322b" stroke-width="2"/><path d="M372 173h43m-41 6h39" stroke="#945034" stroke-width="2"/></g>
<g class="seasonal" data-for="9 10 11"><use href="#leaf" transform="translate(417 81) rotate(38) scale(.71)" color="#ffbb48"/><use href="#leaf" transform="translate(352 121) rotate(-38)" color="#f87339"/><use href="#leaf" transform="translate(675 115) rotate(63) scale(.85)" color="#ffd36f"/><use href="#leaf" transform="translate(513 157) rotate(35) scale(.59)" color="#ff7829"/><use href="#leaf" x="494" y="184" color="#ffbd37"/></g>
<g class="seasonal" data-for="10"><use href="#lantern" transform="translate(397 161) scale(1.22)"/><use href="#lantern" transform="translate(432 174) scale(.75)"/><use href="#lantern" transform="translate(677 160) scale(.89)"/></g>
<g class="seasonal" data-for="11"><use href="#wheat" transform="translate(362 144) rotate(-21)"/><use href="#wheat" transform="translate(382 134) rotate(-4)"/><use href="#wheat" transform="translate(398 150) rotate(16)"/><use href="#wheat" x="704" y="125"/><use href="#wheat" transform="translate(686 128) rotate(-10)"/><use href="#pumpkin" transform="translate(428 172) scale(.85)"/><use href="#pumpkin" transform="translate(461 174) scale(.62)"/></g>
<g class="seasonal" data-for="12"><use href="#star" transform="translate(462 77) scale(1.5)"/>
<path d="M451 104l19-6M444 120l31-8M439 139l43-9M432 162l57-13" stroke="#ffe294" stroke-width="3.4" stroke-linecap="round" stroke-dasharray="0.1 9" fill="none"/>
</g>
<path d="M0 194Q280 162 519 195L457 214H0M800 163Q693 167 616 214H800" fill="var(--pine)"/>
<path d="M800 192Q715 177 651 214H800M0 180Q245 169 379 214H0" fill="var(--forest)"/>
<rect class="seasonal" data-for="1 2 12" width="800" height="214" fill="url(#flakes)" opacity=".46"/></g>
<defs>
<linearGradient id="rgbLine" x2="1" y2=".18"><stop stop-color="#2052da"/><stop offset=".27" stop-color="#09e3fa"/><stop offset=".53" stop-color="#40ff2d"/><stop offset=".78" stop-color="#e7ff6b"/><stop offset="1" stop-color="#ec4dca"/></linearGradient>
<radialGradient id="boardLight"><stop stop-color="#166830"/><stop offset=".56" stop-color="#092317"/><stop offset="1" stop-color="#030908"/></radialGradient>
<pattern id="hexTiles" width="28" height="48.5" patternUnits="userSpaceOnUse"><path d="M0 8V-8M0 8l14 8 14-8M14 16v16L0 40v9M14 32l14 8" fill="none" stroke="#66ff93" opacity=".11"/></pattern>
<g id="traces" fill="none" stroke-linecap="round" stroke-linejoin="round">
<path d="M36 12h314l57 57h68l20 20h94l56-56h71l28-28h72M111 26h202l55 55h103l20 20h115l50-50h66l24-24h66M12 36h259l57 57h92l20 20h162l50-50h78l25-25h67M46 49h175l58 58h94l20 20h209l48-48h100l23-23h40"/>
<path d="M212 65h45l29 29m91-63 26 26h49m209-35h40l21-21m21 61h-14M376 9l24 24h41l27 27h80m153 7h-47l-37 37"/>
<g stroke-width="3"><circle cx="212" cy="65" r="3"/><circle cx="452" cy="57" r="3"/><circle cx="661" cy="22" r="3"/><circle cx="548" cy="60" r="3"/><circle cx="701" cy="67" r="3"/></g></g>
<linearGradient id="teaLight" x2=".08" y2="1"><stop stop-color="#634233"/><stop offset=".6" stop-color="#dfa360"/><stop offset="1" stop-color="#a4ad80"/></linearGradient>
<linearGradient id="celadon"><stop stop-color="#357169"/><stop offset=".3" stop-color="#c6e3b5"/><stop offset=".63" stop-color="#86b29a"/><stop offset="1" stop-color="#20453f"/></linearGradient>
<g id="jasmine"><path d="M0 0Q-14-16-4-18Q4-20 0 0Q10-19 16-10Q20-4 0 0Q21 4 13 12Q6 18 0 0Q1 20-8 16Q-16 13 0 0Q-18 11-18 0Q-18-9 0 0" fill="#fff9df"/><circle r="3" fill="#efac42"/></g>
</defs>
<g class="seasonal" data-for="razer" mask="url(#edge)">
<rect width="800" height="214" fill="url(#boardLight)"/><rect width="800" height="214" fill="url(#hexTiles)"/>
<g stroke="url(#rgbLine)"><use href="#traces"/><use href="#traces" transform="translate(0 214) scale(1 -1)" opacity=".6"/></g>
<g transform="translate(557 107)" stroke-linejoin="round">
<path d="M-104 0l52-91H53l52 91-52 91H-52Z" fill="#020b07" stroke="#20d337" stroke-width="2"/>
<path d="M-92 0l46-80h92L92 0 46 80h-92Z" fill="url(#boardLight)" stroke="#83f658" stroke-opacity=".4"/>
<path d="M-57-13 0-44l57 31-57 31ZM-57 4l57 31L57 4M-57 21l57 31 57-31" stroke="#52ff28" fill="#05140a" fill-opacity=".45" stroke-width="4"/>
<path d="M-14-14h28M0-28V0" stroke="#d2ffd4" stroke-width="5" stroke-linecap="round"/></g>
</g>
<g class="seasonal" data-for="tea" mask="url(#edge)">
<rect width="800" height="214" fill="url(#teaLight)"/>
<circle cx="504" cy="67" r="63" fill="url(#shine)"/><circle cx="504" cy="67" r="32" fill="#ffe3a0"/>
<path fill="#865742" opacity=".66" d="M0 163Q347 17 394 67T474 94Q508 58 565 91T716 21L800 6V214H0Z"/>
<path fill="#435842" d="M0 143L367 82Q420 127 464 113T567 93Q623 113 660 73T733 64L800 24V214H0Z"/>
<path fill="#2a4036" d="M0 178Q359 71 456 132T690 97Q754 46 800 82V214H0Z"/>
<path fill="#102e27" d="M0 160Q443 138 526 163T800 136V214H0Z"/>
<g color="#49332d" transform="translate(409 55)"><use href="#bird"/><use href="#bird" transform="translate(28 12) scale(.7)"/></g>
<g transform="translate(575 142)">
<ellipse cy="44" rx="105" ry="12" fill="#081e1a" opacity=".56"/>
<path d="M-95 27q95-23 190 0-12 24-95 23t-95-23" fill="#b49357"/><ellipse cy="25" rx="93" ry="17" fill="#42675a" stroke="#f8d07c" stroke-width="3"/>
<path d="M-30 25h60v10q-27 6-60 0Z" fill="url(#celadon)"/>
<path d="M-69-35q9 68 69 68t69-68Z" fill="url(#celadon)"/>
<path d="M-62-11Q0 14 62-11M-58-2Q0 19 58-2" stroke="#336452" stroke-width="2" fill="none"/>
<ellipse cy="-35" rx="69" ry="16" fill="#fbebbb" stroke="#dda848" stroke-width="2"/><ellipse cy="-33" rx="61" ry="11" fill="#a55720"/><ellipse cy="-33" rx="57" ry="9" fill="#d88631"/>
<use href="#jasmine" transform="translate(-12 -33) scale(.64 .32)"/>
<g fill="none" stroke="#fffbdc" stroke-width="4" opacity=".66" stroke-linecap="round"><path d="M-10-55C-46-82 23-85-11-122M15-58C-4-78 46-92 23-111"/></g></g>
<path d="M800 2Q722 58 706 147L673 203M742 64l-37-16M720 100l65-21" stroke="#352b21" stroke-width="6" fill="none"/>
<path fill="#729047" d="M733 70Q671 73 662 45Q708 41 733 70M741 55Q752 14 708 3Q709 27 741 55M720 110Q726 62 792 76Q767 103 720 110M699 148Q721 109 770 141Q743 155 699 148M700 147Q660 130 678 102Q708 128 700 147M720 149Q739 176 709 200Q700 173 720 149"/>
<use href="#jasmine" transform="translate(737 59) rotate(17) scale(1.32)"/><use href="#jasmine" transform="translate(773 37) scale(.84)"/><use href="#jasmine" transform="translate(700 135) rotate(-15)"/><use href="#jasmine" transform="translate(686 165) scale(.85)"/><use href="#jasmine" transform="translate(478 181) rotate(34)"/>
</g>
</svg>'''
