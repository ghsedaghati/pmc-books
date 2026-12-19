
(function(){
"use strict";
const KIND=(JSON.parse(document.getElementById("payload").textContent).kind);
const P=JSON.parse(document.getElementById('payload').textContent);
let PAID=P.mode==='paid';
const LS={get(k,d){try{const v=localStorage.getItem('pmcb-'+KIND+'-'+k);return v==null?d:JSON.parse(v)}catch(e){return d}},
          set(k,v){try{localStorage.setItem('pmcb-'+KIND+'-'+k,JSON.stringify(v))}catch(e){}},
          del(k){try{localStorage.removeItem('pmcb-'+KIND+'-'+k)}catch(e){}}};
const $=s=>document.querySelector(s);
const FA=n=>String(n).replace(/\d/g,d=>'۰۱۲۳۴۵۶۷۸۹'[d]);
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const inl=s=>esc(s).replace(/\*\*(.+?)\*\*/g,'<b>$1</b>');
const b64d=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const b64e=u=>btoa(String.fromCharCode(...new Uint8Array(u)));

/* ================= access ================= */
const sha=async t=>new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(t)));
const hasCrypto=!!(window.crypto&&crypto.subtle);
let account=null; // {u} when the full version is unlocked
let WEB=false, KEY=null; const loading={};
function loadSession(si){
  const s=B.sessions[si]; if(!s||!WEB||isLoaded(s)||s.locked) return Promise.resolve();
  if(loading[si]) return loading[si];
  const pad=String(s.n).padStart(2,'0');
  return loading[si]=(async()=>{
    const r=await fetch(s.enc?`s${pad}.enc.json`:`s${pad}.json`,{cache:'no-cache'}); if(!r.ok) throw new Error('http '+r.status);
    let full; if(s.enc){ const j=await r.json(); const key=await crypto.subtle.importKey('raw',KEY,{name:'AES-GCM'},false,['decrypt']);
      full=JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:b64d(j.iv)},key,b64d(j.ct)))); } else full=await r.json();
    const k=B.sessions.findIndex(x=>x.n===s.n); B.sessions[k]=Object.assign({},B.sessions[k],full);
  })().catch(e=>{ delete loading[si]; throw e; });
}
const loadAll=()=>Promise.all(B.sessions.map((s,k)=>loadSession(k).catch(()=>{})));
async function openLocked(raw){
  if(WEB){ const fp=b64e(await crypto.subtle.digest('SHA-256',raw)).slice(0,16); if(fp!==P.fp) throw new Error('fp');
    KEY=raw; return Object.assign({},P.data,{sessions:P.data.sessions.map(s=>s.locked?Object.assign({},s,{locked:0}):s)}); }
  const key=await crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},false,['decrypt']);
  const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:b64d(P.lock.iv)},key,b64d(P.lock.ct));
  const paid=JSON.parse(new TextDecoder().decode(pt)).sessions;
  return Object.assign({},P.data,{sessions:P.data.sessions.map(s=>s.locked?(paid.find(x=>x.n===s.n)||s):s)});
}
async function login(u,p){
  const un=u.trim().toLowerCase(); const id=b64e(await sha('pmc-user-id:'+un)).slice(0,22);
  const e=(P.users||[]).find(x=>x.id===id); if(!e) throw new Error('bad');
  const salt=(await sha('pmc-user-salt:'+un)).slice(0,16);
  const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(p),'PBKDF2',false,['deriveKey']);
  const kek=await crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:P.iter,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
  const raw=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:b64d(e.iv)},kek,b64d(e.w)));
  const data=await openLocked(raw); return {data,raw,u:u.trim()};
}
async function boot(){
  if(P.web){ WEB=true; try{ const r=await fetch('book.json',{cache:'no-cache'}); Object.assign(P,await r.json()); PAID=P.mode==='paid'; }catch(e){ document.body.innerHTML='<p style="padding:40px;font-family:sans-serif;text-align:center">بارگذاری کتاب ممکن نشد. اتصال اینترنت را بررسی کنید.</p>'; return; }
    if('serviceWorker' in navigator&&location.protocol==='https:') navigator.serviceWorker.register('../sw.js').catch(()=>{}); }
  if(P.mode!=='paid'){ start(P.data); return; }
  let data=P.data; const ck=LS.get('ck',null);
  if(ck&&hasCrypto){ if(ck.fp===P.fp){ try{ data=await openLocked(b64d(ck.k)); account={u:ck.u}; }catch(e){ LS.del('ck'); } } else LS.del('ck'); }
  start(data);
}
function openLogin(){ const sh=$('#loginSheet'); $('#lgE').textContent=hasCrypto?'':'این مرورگر از ورود پشتیبانی نمی‌کند؛ با Chrome یا Safari جدید باز کنید.'; openSheet(sh); setTimeout(()=>$('#lgU').focus(),250); }
function logout(){ LS.del('ck'); account=null; KEY=null; start(P.data); toast('از حساب خارج شدید'); }
document.getElementById('loginForm').addEventListener('submit',async e=>{
  e.preventDefault(); const u=$('#lgU').value, p=$('#lgP').value; if(!u.trim()||!p){ $('#lgE').textContent='نام کاربری و رمز عبور را وارد کنید.'; return; }
  $('#lgE').textContent='در حال بررسی…'; $('#lgB').disabled=true;
  try{ const r=await login(u,p); account={u:r.u};
    if($('#lgR').checked) LS.set('ck',{k:b64e(r.raw),fp:P.fp,u:r.u}); else LS.del('ck');
    $('#lgP').value=''; closeAll(); start(r.data); confetti(); toast('خوش آمدید! نسخه کامل باز شد 🎉');
  }catch(err){ $('#lgE').textContent='نام کاربری یا رمز عبور درست نیست.'; const c=$('#loginForm'); c.classList.remove('shake'); void c.offsetWidth; c.classList.add('shake'); }
  $('#lgB').disabled=false;
});

/* ================= state ================= */
let B, pages=[], cur=0, busy=false;
const DEF_PAL=KIND==='full'?'rose':'teal';
const S={ theme:'light', font:'Vazirmatn', fs:18, lh:2, measure:'m', justify:true, anim:true, edge:true, pal:DEF_PAL };
Object.assign(S,LS.get('settings',{}));
let visited=new Set(LS.get('visited',[])), bms=LS.get('bms',[]), notes=LS.get('notes',{}), prog=LS.get('prog',{});
// prog: {xp:0, done:{id:true}, q:{sess:{qi:correct}}, ...}
prog=Object.assign({xp:0,aw:{},res:{}},prog);

let started=false;
function start(data){
  const keep=started&&pages[cur]?pages[cur].id:null;
  B=data; $('#app').classList.remove('hidden');
  buildPages(); if(!started){ applySettings(); bindUI(); started=true; }
  const pid=keep||LS.get('pid',null); let idx=pid?pages.findIndex(p=>p.id===pid):-1;
  if(idx<0) idx=Math.min(LS.get('page',0),pages.length-1);
  go(Math.max(0,idx),0,true);
  updXP();
  if(!LS.get('hinted',false)){ setTimeout(()=>{$('#hint').classList.add('show');setTimeout(()=>$('#hint').classList.remove('show'),3800)},900); LS.set('hinted',true); }
}

/* ================= pages ================= */
function buildPages(){
  pages=[{id:'cover',type:'cover',title:B.title,sub:B.subtitle}];
  B.sessions.forEach((s,si)=>{
    if(s.locked){ pages.push({id:`s${s.n}-o`,type:'locked',si,title:`جلسه ${s.ord} 🔒`,sub:s.title}); return; }
    pages.push({id:`s${s.n}-o`,type:'open',si,title:`جلسه ${s.ord}`,sub:s.title});
    if(B.kind==='full'&&(s.wu&&(s.wu.length||s.wu===1))) pages.push({id:`s${s.n}-w`,type:'warm',si,title:'گرم کردن ذهن',sub:`جلسه ${s.ord}: ${s.title}`});
    (s.secs?s.secs.map(x=>x.h):(s.secT||[])).forEach((h,ci)=>pages.push({id:`s${s.n}-c${ci}`,type:'sec',si,ci,title:h,sub:`جلسه ${s.ord}: ${s.title}`}));
    pages.push({id:`s${s.n}-k`,type:'keys',si,title:B.kind==='full'?'پیام‌های کلیدی و واژه‌نامه':'پیام‌های کلیدی',sub:`جلسه ${s.ord}: ${s.title}`});
    pages.push({id:`s${s.n}-a`,type:'act',si,title:'فعالیت‌ها و بازی‌های یادگیری',sub:`جلسه ${s.ord}: ${s.title}`});
  });
  pages.push({id:'report',type:'report',title:'کارنامه من',sub:B.title});
  const sc=$('#scrub'); sc.max=pages.length-1;
}
function textOf(p){
  const s=B.sessions[p.si]; if(s&&!s.secs&&p.type!=='locked') return '';
  if(p.type==='sec') return s.secs[p.ci].b.map(b=>[].concat(b.x||[],b.l||[],b.h||[],(b.r||[]).flat()).join(' ')).join(' ');
  if(p.type==='open'||p.type==='locked') return (s.ov||[]).join(' ');
  if(p.type==='keys') return (s.keys||[]).join(' ')+' '+(s.gl||[]).flat().join(' ')+' '+(s.next||'');
  return '';
}
function mins(t){ const w=t.split(/\s+/).length; return Math.max(1,Math.round(w/170)); }
function blocks(arr){
  return arr.map(b=>{
    switch(b.t){
      case 'p': return `<p>${inl(b.x)}</p>`;
      case 'h': return `<h3>${inl(b.x)}</h3>`;
      case 'ul': return `<ul>${b.x.map(i=>`<li>${inl(i)}</li>`).join('')}</ul>`;
      case 'ol': return `<ol>${b.x.map(i=>`<li>${inl(i)}</li>`).join('')}</ol>`;
      case 'c': { const L={note:['💡','نکته'],warning:['🚩','زنگ خطر'],example:['🧩','مثال'],quote:['❝','سخن استاد'],question:['❓','پرسش'],answer:['🗣️','پاسخ استاد'],result:['✅','نتیجه'],remark:['📝','حاشیه'],tip:['✨','کاربرد در مشاوره'],overview:['🌟','در یک نگاه']}[b.k]||['💡','نکته'];
        return `<div class="co ${b.k}"><div class="lbl"><i>${L[0]}</i>${esc(b.l||L[1])}</div><p>${inl(b.x)}</p></div>`; }
      case 'tb': return `<div class="tbl" data-noswipe><table><thead><tr>${b.h.map(h=>`<th>${inl(h)}</th>`).join('')}</tr></thead><tbody>${b.r.map(r=>`<tr>${r.map(c=>`<td>${inl(c)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
      default: return '';
    }
  }).join('');
}
function stars(si){
  const s=B.sessions[si], r=prog.res[s.n]||{}; let n=0;
  if(visited.has(`s${s.n}-a`)) n=1;
  if((r.q||0)>=0.6) n=2;
  if((r.q||0)>=0.8 && r.m) n=3;
  return n;
}
function starHTML(n){return `<span class="stars">${[0,1,2].map(i=>i<n?'★':'<span class="off">★</span>').join('')}</span>`}
function sessPct(si){ const s=B.sessions[si]; const ids=pages.filter(p=>p.si===si).map(p=>p.id); return Math.round(100*ids.filter(i=>visited.has(i)).length/ids.length); }

function isLoaded(s){ return !!(s&&s.secs); }
function skeleton(){ return `<div class="content" style="padding-top:30px">${[90,70,96,60,84].map((w,i)=>`<div style="height:${i?14:28}px;width:${w}%;border-radius:10px;background:var(--line);margin:14px 0;animation:pulse 1.2s ease-in-out ${i*.1}s infinite alternate"></div>`).join('')}<p class="empty" style="margin-top:20px">در حال آماده‌سازی صفحه…</p></div><style>@keyframes pulse{to{opacity:.4}}</style>`; }
function render(p){
  if(p.si!=null&&p.type!=='locked'&&!isLoaded(B.sessions[p.si])) return skeleton();
  const s=p.si!=null?B.sessions[p.si]:null;
  let h='';
  if(p.type==='cover'){
    const nS=B.sessions.length, pct=Math.round(100*visited.size/pages.length);
    h=`<div class="hero"><div class="k">${esc(B.kicker)}</div><h1>${esc(B.title)}</h1><div class="kw">${esc(B.subtitle)}</div>
       <span class="badge">آخرین به‌روزرسانی: ${esc(B.updated)}</span></div>
       <div class="stats"><div class="stat"><b>${FA(nS)}</b><span>جلسه</span></div><div class="stat"><b>${FA(pct)}٪</b><span>پیشرفت مطالعه</span></div><div class="stat"><b>${FA(prog.xp)}</b><span>امتیاز</span></div></div>
       <div class="cta"><button class="btn primary" data-go="${Math.max(1,LS.get('page',1))}">${LS.get('page',0)>0?'ادامه مطالعه':'شروع مطالعه'}</button><button class="btn" data-open="drawer">فهرست جلسات</button></div>
       ${PAID?(account?`<div class="freebar"><span style="font-size:22px">✅</span><div class="grow">نسخه کامل باز است · ${esc(account.u)}</div></div>`:`<div class="freebar"><span style="font-size:22px">🎁</span><div class="grow"><b>جلسه اول رایگان است.</b> از جلسه دوم به بعد به نام کاربری و رمز عبور نیاز دارید.</div><button class="btn primary" data-login>ورود</button></div>`):''}
       <div class="cards">${B.sessions.map((x,i)=>`<button class="scard" data-go="${pages.findIndex(q=>q.id===`s${x.n}-o`)}"><div class="num">${FA(x.n)}</div><div class="t"><b>${esc(x.title)}</b><small>جلسه ${esc(x.ord)} · ${x.locked?'<span class="lk">🔒 نسخه کامل</span>':FA(sessPct(i))+'٪ خوانده‌شده'}</small><br>${starHTML(stars(i))}</div></button>`).join('')}</div>
       <p class="empty">برای ورق زدن، انگشت را از <b>چپ به راست</b> بکشید؛ یا از دکمه‌های پایین و کلیدهای جهت‌نما استفاده کنید.</p>`;
  } else if(p.type==='open'){
    const secPages=pages.map((q,i)=>({q,i})).filter(o=>o.q.si===p.si&&o.q.type!=='open');
    const total=secPages.reduce((a,o)=>a+mins(textOf(o.q)),0);
    h=`<div class="hero"><div class="k">${esc(B.kicker)} · ${B.kind==='full'?'خلاصه جلسه':'خلاصه کوتاه جلسه'}</div><h2>جلسه ${esc(s.ord)}</h2><h1 style="margin-top:0">${esc(s.title)}</h1><div class="kw">${esc(s.kw)}</div><span class="badge">⏱ حدود ${FA(total)} دقیقه مطالعه</span></div>
       <div class="content ${S.justify?'justify':''}" style="margin-top:16px"><div class="co overview"><div class="lbl"><i>🌟</i>این جلسه در یک نگاه</div><ul style="margin:0">${s.ov.map(x=>`<li>${inl(x)}</li>`).join('')}</ul></div></div>
       <div class="sec-kicker" style="margin-top:18px">در این جلسه</div>
       <ul class="toc-in">${secPages.map(o=>`<li><button data-go="${o.i}"><span class="ring" style="--p:${visited.has(o.q.id)?100:0}%"></span>${esc(o.q.title)}<em>${FA(mins(textOf(o.q)))} دقیقه</em></button></li>`).join('')}</ul>`;
  } else if(p.type==='warm'){
    const W=s.wu||[], my=(LS.get('wu',{})||{})[s.n]||{}, done=Object.keys(my).length;
    h=`<div class="wuhero"><span class="fl" style="left:16px;top:12px">🔥</span><span class="fl" style="left:54px;top:22px;font-size:22px;animation-delay:1.2s">💡</span>
       <div style="font-size:13px;opacity:.9">جلسه ${esc(s.ord)} · پیش از شروع</div><h1>گرم کردن ذهن</h1><p>پیش از خواندن، حدس بزنید. پاسخ درست نیست یا غلط؛ پیش‌بینی شماست. در پایان جلسه، در «🔁 پیش‌بینی‌ها» می‌بینید چقدر درست حدس زده‌اید.</p></div>
       <div class="wustat"><span>پیش‌بینی‌ها</span><div class="bar"><i id="wuBar" style="width:${W.length?100*done/W.length:0}%"></i></div><b id="wuCnt">${FA(done)}/${FA(W.length)}</b></div>
       <div data-noswipe>${W.map((w,i)=>`<div class="gcard wucard" data-i="${i}"><div class="gq"><span class="n">${FA(i+1)}</span><span>${inl(w.x)}</span></div>
         <div class="agree"><button data-v="1" class="${my[i]===true?'on':''}">👍 موافقم</button><button data-v="0" class="${my[i]===false?'on':''}">👎 مخالفم</button></div></div>`).join('')}</div>
       ${s.wq?`<div class="gcard" data-noswipe><div class="gq"><span class="n">؟</span><span><b>یک پرسش برای فکر کردن:</b> ${inl(s.wq)}</span></div><textarea id="wqT" rows="3" style="width:100%;border:1.5px solid var(--line);border-radius:14px;padding:12px;font:inherit;background:var(--bg);color:var(--ink)" placeholder="فکرتان را در چند کلمه بنویسید (فقط روی همین دستگاه ذخیره می‌شود)">${esc(((LS.get('wq',{})||{})[s.n])||'')}</textarea><div class="cta" style="margin-top:8px"><button class="btn" id="wqS">ذخیره</button></div></div>`:''}
       <div class="sec-kicker" style="margin-top:18px">در این جلسه می‌خوانید</div><ul class="toc-in">${s.secs.map(x=>`<li><button disabled style="opacity:1">📄 ${esc(x.h)}</button></li>`).join('')}</ul>`;
  } else if(p.type==='locked'){
    h=`<div class="hero"><div class="k">${esc(B.kicker)} · نسخه کامل</div><h2>جلسه ${esc(s.ord)}</h2><h1 style="margin-top:0">${esc(s.title)}</h1><div class="kw">${esc(s.kw)}</div><span class="badge">🔒 ویژه نسخه کامل</span></div>
       <div class="content ${S.justify?'justify':''}" style="margin-top:16px"><div class="co overview"><div class="lbl"><i>🌟</i>این جلسه در یک نگاه</div><ul style="margin:0">${(s.ov||[]).map(x=>`<li>${inl(x)}</li>`).join('')}</ul></div></div>
       <div class="lockbox"><div class="big">🔐</div><h3>این جلسه در نسخه کامل است</h3>
       <p>جلسه اول رایگان است. <b>از جلسه دوم به بعد</b>، برای خواندن متن کامل، واژه‌نامه، بررسی‌های سریع و همه بازی‌های یادگیری به <b>نام کاربری و رمز عبور</b> نیاز دارید. نسخه کامل ویژه خریداران است و پس از تهیه آن، نام کاربری و رمز عبور به شما داده می‌شود.</p>
       <button class="btn primary" data-login>ورود با نام کاربری و رمز عبور</button>
       <ul class="locklist">${(s.secT||[]).map(t=>`<li>🔒 ${inl(t)}</li>`).join('')}</ul></div>`;
  } else if(p.type==='sec'){
    const sec=s.secs[p.ci];
    h=`<div class="sec-kicker">جلسه ${esc(s.ord)} · ${esc(s.title)}</div><h2 class="sec-title">${inl(sec.h)}</h2>
       <span class="readtime">⏱ ${FA(mins(textOf(p)))} دقیقه</span>
       <div class="content ${S.justify?'justify':''}">${blocks(sec.b)}</div>${checksHTML(p,sec)}`;
  } else if(p.type==='keys'){
    h=`<div class="sec-kicker">جلسه ${esc(s.ord)} · ${esc(s.title)}</div><h2 class="sec-title">پیام‌های کلیدی جلسه</h2>
       <div class="content ${S.justify?'justify':''}"><ol>${s.keys.map(x=>`<li>${inl(x)}</li>`).join('')}</ol>
       ${B.kind==='full'&&s.gl&&s.gl.length?`<h3>واژه‌نامه اصطلاحات جلسه</h3>${blocks([{t:'tb',h:['اصطلاح','معنا در این جلسه'],r:s.gl}])}`:''}
       ${s.next?`<div class="co result"><div class="lbl"><i>➡️</i>در جلسه بعد</div><p>${inl(s.next)}</p></div>`:''}</div>`;
  } else if(p.type==='act'){
    h=`<div class="sec-kicker">جلسه ${esc(s.ord)} · ${esc(s.title)}</div><h2 class="sec-title">فعالیت‌ها و بازی‌های یادگیری</h2>
       <div class="scorebar"><div style="font-size:30px">🏆</div><div class="grow"><div style="font-weight:800;font-size:14px">ستاره‌های این جلسه ${starHTML(stars(p.si))}</div><div style="font-size:12px;color:var(--muted)">۶۰٪ در آزمون = ۲ ستاره · ۸۰٪ در آزمون و حل جورچین = ۳ ستاره</div></div></div>
       <div class="act-tabs" id="actTabs" data-noswipe></div><div class="game" id="gameBox"></div>`;
  } else if(p.type==='report'){
    h=reportHTML();
  }
  return `<div class="sheet">${h}</div>`;
}

function reportHTML(){
  const lvl=Math.floor(prog.xp/150)+1, into=prog.xp%150;
  const got=k=>!!prog.aw['badge:'+k];
  const all=B.sessions.length, read=B.sessions.filter((x,i)=>visited.has(`s${x.n}-a`)).length, three=B.sessions.filter((x,i)=>stars(i)===3).length;
  const bd=[['📖','اولین جلسه',read>=1],['🔥','نیمه راه',read>=Math.ceil(all/2)],['🎓','پایان کتاب',read>=all],['🎯','تیرانداز (آزمون کامل)',B.sessions.some(x=>(prog.res[x.n]||{}).q===1)],['🧩','استاد جورچین',B.sessions.some(x=>(prog.res[x.n]||{}).m)],['🌟','سه‌ستاره',three>=1],['💎','الماس (همه سه‌ستاره)',three===all],['🪞','اهل تأمل',Object.keys(prog.aw).some(k=>k.startsWith('ref:'))]].concat(B.kind==='full'?[['🩺','مشاور کاردان',Object.keys(prog.aw).filter(k=>k.startsWith('cs:')).length>=6],['🧠','حافظه طلایی',Object.keys(prog.aw).some(k=>k.startsWith('mem:'))],['⚡','برق‌آسا',B.sessions.some(x=>((prog.res[x.n]||{}).spd||0)>=8)],['✋','پرسش‌گر (۲۰ بررسی سریع)',Object.keys(prog.aw).filter(k=>k.startsWith('pc:')).length>=20],['🔢','نظم‌دهنده',Object.keys(prog.aw).some(k=>k.startsWith('seq:'))]]:[]);
  return `<h2 class="sec-title">کارنامه من</h2>
   <div class="level"><div class="lv">${FA(lvl)}</div><div style="flex:1"><b>سطح ${FA(lvl)}</b> · ${FA(prog.xp)} امتیاز<div class="bar"><i style="width:${Math.round(into/1.5)}%"></i></div><small>${FA(150-into)} امتیاز تا سطح بعد</small></div></div>
   <div class="sec-kicker">نشان‌ها</div><div class="badges">${bd.map(b=>`<div class="bdg ${b[2]?'got':''}"><span class="e">${b[0]}</span>${b[1]}</div>`).join('')}</div>
   ${reviewHTML()}
   <div class="sec-kicker" style="margin-top:18px">جلسه‌ها</div>
   <div class="cards">${B.sessions.map((x,i)=>{const r=prog.res[x.n]||{};return `<button class="scard" data-go="${Math.max(pages.findIndex(q=>q.id===`s${x.n}-a`),pages.findIndex(q=>q.id===`s${x.n}-o`))}"><div class="num">${FA(x.n)}</div><div class="t"><b>${esc(x.title)}${x.locked?' 🔒':''}</b><small>آزمون: ${r.q!=null?FA(Math.round(r.q*100))+'٪':'—'} · خوانده‌شده: ${FA(sessPct(i))}٪</small><br>${starHTML(stars(i))}</div></button>`}).join('')}</div>
   <div class="cta"><button class="btn" id="resetProg">پاک کردن پیشرفت و امتیازها</button></div>`;
}

/* ================= page map ================= */
let mapSi=null;
function openMap(){ mapSi=pages[cur].si!=null?pages[cur].si:0; drawMap(); openSheet($('#mapSheet')); }
function drawMap(){
  const sh=$('#mapSheet'), ic={open:'🌟',warm:'🔥',sec:'📄',keys:'🔑',act:'🎮',locked:'🔒',report:'🏆',cover:'📘'};
  const items=pages.map((q,i)=>({q,i})).filter(o=>o.q.si===mapSi);
  sh.innerHTML=`<div class="grab"></div><h3>🗺️ نقشه کتاب</h3>
   <div class="mapchips" data-noswipe>${B.sessions.map((x,k)=>`<button data-k="${k}" class="${k===mapSi?'on':''}">${x.locked?'🔒':FA(x.n)}<small>${x.locked?'نسخه کامل':FA(sessPct(k))+'٪'}</small></button>`).join('')}</div>
   <div style="font-weight:800;margin:2px 0 10px">جلسه ${esc(B.sessions[mapSi].ord)}: ${esc(B.sessions[mapSi].title)}</div>
   <div class="mapgrid">${items.map(o=>`<button data-go="${o.i}" class="${o.i===cur?'cur':''} ${visited.has(o.q.id)?'v':''}"><span class="e">${ic[o.q.type]||'📄'}</span><span>${esc(o.q.type==='open'?'آغاز جلسه':o.q.title)}</span></button>`).join('')}</div>
   <div class="maprow"><button class="btn" data-go="0">📘 جلد کتاب</button><button class="btn" data-go="${pages.length-1}">🏆 کارنامه</button></div>`;
  sh.querySelectorAll('.mapchips button').forEach(b=>b.onclick=()=>{ mapSi=+b.dataset.k; drawMap(); });
  sh.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>{ const t=+b.dataset.go; closeAll(); setTimeout(()=>go(t,t>cur?1:-1),180); });
  const c=sh.querySelector('.mapchips .on'); if(c) c.scrollIntoView({inline:'center',block:'nearest'});
}
/* swipe up on the dock opens the map */
(()=>{ let y0=null; document.addEventListener('touchstart',e=>{ y0=e.target.closest&&e.target.closest('.dock')?e.touches[0].clientY:null; },{passive:true});
  document.addEventListener('touchend',e=>{ if(y0!=null&&y0-e.changedTouches[0].clientY>40) openMap(); y0=null; },{passive:true}); })();
/* ================= navigation ================= */
function nextUpHTML(i){
  if(i>=pages.length-1) return '';
  const q=pages[i+1], ic={open:'🌟',warm:'🔥',sec:'📄',keys:'🔑',act:'🎮',locked:'🔒',report:'🏆'}[q.type]||'📖';
  return `<button class="nextup rv" data-go="${i+1}"><span class="ic">${ic}</span><span class="t"><small>${q.si!==pages[i].si&&q.si!=null?'جلسه بعد':'صفحه بعد'}</small><b>${esc(q.title)}</b></span><span class="ar">←</span></button>`;
}
function splash(si){
  const s=B.sessions[si]; if(!s||!S.anim||matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  $('#spO').textContent='جلسه'; $('#spN').textContent=FA(s.n); $('#spT').textContent=s.title;
  const sp=$('#splash'); clearTimeout(splash.t); sp.classList.remove('show','hide'); void sp.offsetWidth; sp.classList.add('show');
  splash.t=setTimeout(()=>sp.classList.remove('show'),2650);
  sp.onclick=()=>{ clearTimeout(splash.t); sp.classList.remove('show'); sp.classList.add('hide'); setTimeout(()=>sp.classList.remove('hide'),360); };
}
function reveal(el){
  const items=el.querySelectorAll('.content > *, .gcard, .co, .toc-in li, .scard, .cards > *, .lockbox, .sec-kicker, .wustat, .nextup');
  if(!S.anim||!('IntersectionObserver' in window)){ items.forEach(x=>x.classList.add('in')); return; }
  const io=new IntersectionObserver(es=>es.forEach(e=>{ if(e.isIntersecting){ e.target.classList.add('in'); io.unobserve(e.target); } }),{root:el,threshold:.06});
  items.forEach((x,k)=>{ x.classList.add('rv'); x.style.transitionDelay=Math.min(k,6)*45+'ms'; io.observe(x); });
}
function updNav(){
  const p=pages[cur], si=p.si;
  const sesIdx=B.sessions.map((s,k)=>k);
  $('#bPrevS').disabled=cur===0;
  $('#bNextS').disabled=cur===pages.length-1||(si!=null&&si===B.sessions.length-1);
  const C=100.5, frac=pages.length>1?cur/(pages.length-1):1; $('#dkRing').style.strokeDashoffset=C*(1-frac);
  $('#dkNum').textContent=FA(cur+1);
  $('#pgInfo').textContent=`صفحه ${FA(cur+1)} از ${FA(pages.length)}`;
  $('#dkSes').textContent=si!=null?`جلسه ${B.sessions[si].ord}`:(p.type==='cover'?'آغاز کتاب':'کارنامه');
  $('#segbar').innerHTML=B.sessions.map((s,k)=>`<button data-s="${k}" class="${k===si?'cur':''} ${s.locked?'lk':''}" title="جلسه ${esc(s.ord)}: ${esc(s.title)}" aria-label="جلسه ${esc(s.ord)}"><i style="--p:${s.locked?0:sessPct(k)}%"></i></button>`).join('');
  $('#segbar').querySelectorAll('button').forEach(b=>b.onclick=()=>goSession(+b.dataset.s));
}
function goSession(k){ const t=pages.findIndex(q=>q.si===k); if(t>=0) go(t,t>cur?1:-1); }
const nextS=()=>{ const si=pages[cur].si; if(si==null){ if(cur===0) goSession(0); return; } if(si<B.sessions.length-1) goSession(si+1); };
const prevS=()=>{ const si=pages[cur].si; if(si==null){ if(cur===pages.length-1) goSession(B.sessions.length-1); return; } const first=pages.findIndex(q=>q.si===si); if(cur>first) go(first,-1); else if(si>0) goSession(si-1); };
function go(i,dir,instant){
  if(i<0||i>=pages.length||busy) return;
  const stage=$('#stage'), old=stage.querySelector('.page');
  const prevSi=pages[cur]?pages[cur].si:null;
  const el=document.createElement('div'); el.className='page'; el.innerHTML=render(pages[i])+nextUpHTML(i);
  const animate=!instant&&S.anim&&old&&dir!==0;
  if(animate){
    busy=true; stage.appendChild(el);
    const n=dir>0?'n':'p'; el.classList.add('flip-in-'+n); old.classList.add('flip-out-'+n);
    setTimeout(()=>{old.remove();el.classList.remove('flip-in-'+n);busy=false},500);
  } else { if(old) old.remove(); stage.appendChild(el); }
  cur=i; LS.set('page',i); LS.set('pid',pages[i].id);
  const p=pages[i];
  if(!instant&&p.si!=null&&p.si!==prevSi&&dir!==0) splash(p.si);
  if(!visited.has(p.id)&&(p.si==null||isLoaded(B.sessions[p.si])||p.type==='locked')){visited.add(p.id);LS.set('visited',[...visited]);
    if(p.type==='act') award('read:'+B.sessions[p.si].n,15,'پایان مطالعه جلسه! +۱۵');}
  $('#tTitle').textContent=p.title; $('#tSub').textContent=p.sub||'';
  $('#scrub').value=i;
  $('#bBook').classList.toggle('on',bms.includes(p.id));
  $('#bPrev').disabled=i===0; $('#bNext').disabled=i===pages.length-1;
  updNav();
  wire(el); reveal(el);
  if(p.si!=null&&isLoaded(B.sessions[p.si])){
    if(p.type==='act') initAct(el,p.si);
    if(p.type==='sec') initChecks(el,p);
    if(p.type==='warm') initWarm(el,p);
  }
  if(p.si!=null&&p.type!=='locked'&&!isLoaded(B.sessions[p.si])) loadSession(p.si).then(()=>refreshAt(i)).catch(()=>{ el.innerHTML='<div class="content"><p class="empty" style="padding-top:40px">بارگذاری این صفحه ممکن نشد. اتصال اینترنت را بررسی کنید و دوباره امتحان کنید.</p><div class="cta"><button class="btn primary" onclick="location.reload()">تلاش دوباره</button></div></div>'; });
  if(p.si!=null) idle(()=>loadSession(p.si+1).catch(()=>{})); else if(p.type==='cover') idle(()=>loadSession(0).catch(()=>{}));
}
function refreshAt(i){ if(busy) return setTimeout(()=>refreshAt(i),120); if(cur===i) go(i,0,true); }
const idle=f=>('requestIdleCallback' in window)?requestIdleCallback(f,{timeout:2500}):setTimeout(f,900);
function initWarm(el,p){
  const s=B.sessions[p.si], W=s.wu||[];
  el.querySelectorAll('.wucard').forEach(c=>{ const i=+c.dataset.i; c.querySelectorAll('.agree button').forEach(b=>b.onclick=()=>{
    const all=LS.get('wu',{})||{}; const my=all[s.n]=all[s.n]||{}; my[i]=b.dataset.v==='1'; LS.set('wu',all);
    c.querySelectorAll('.agree button').forEach(x=>x.classList.toggle('on',x===b)); award(`wu:${s.n}:${i}`,3,'+۳');
    const d=Object.keys(my).length; el.querySelector('#wuCnt').textContent=`${FA(d)}/${FA(W.length)}`; el.querySelector('#wuBar').style.width=(100*d/W.length)+'%';
    if(d===W.length) toast('آماده‌اید! حالا جلسه را بخوانید 📖'); }); });
  const t=el.querySelector('#wqT'); if(t) el.querySelector('#wqS').onclick=()=>{ const all=LS.get('wq',{})||{}; all[s.n]=t.value; LS.set('wq',all); if(t.value.trim().length>=5) award('wq:'+s.n,5,'+۵'); else toast('ذخیره شد'); };
}
const next=()=>go(cur+1,1), prev=()=>go(cur-1,-1);
function wire(el){
  el.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>{const t=+b.dataset.go;go(t,t>cur?1:-1)});
  el.querySelectorAll('[data-open="drawer"]').forEach(b=>b.onclick=()=>openDrawer('toc'));
  el.querySelectorAll('[data-login]').forEach(b=>b.onclick=openLogin);
  const r=el.querySelector('#resetProg'); if(r) r.onclick=()=>{ if(confirm('همه امتیازها، ستاره‌ها و پیشرفت پاک شود؟')){prog={xp:0,aw:{},res:{}};visited=new Set();LS.set('prog',prog);LS.set('visited',[]);updXP();go(cur,0,true);} };
}

/* swipe: finger left → right = next page */
(function(){
  let x0=null,y0=0,t0=0,ok=true;
  const st=()=>$('#stage');
  document.addEventListener('touchstart',e=>{ if(!$('#app')||!st()||!st().contains(e.target)) {x0=null;return}
    ok=!e.target.closest('[data-noswipe],input,textarea,select'); const t=e.touches[0]; x0=t.clientX;y0=t.clientY;t0=Date.now(); },{passive:true});
  document.addEventListener('touchend',e=>{ if(x0==null||!ok) return; const t=e.changedTouches[0]; const dx=t.clientX-x0, dy=t.clientY-y0; x0=null;
    if(Math.abs(dx)>60 && Math.abs(dx)>Math.abs(dy)*1.6 && Date.now()-t0<900){ dx>0?next():prev(); } },{passive:true});
  // mouse drag on desktop
  let mx=null,my=0; document.addEventListener('mousedown',e=>{ if(st()&&st().contains(e.target)&&!e.target.closest('[data-noswipe],button,input,textarea,a')){mx=e.clientX;my=e.clientY} });
  document.addEventListener('mouseup',e=>{ if(mx==null) return; const dx=e.clientX-mx,dy=e.clientY-my; mx=null; if(Math.abs(dx)>90&&Math.abs(dx)>Math.abs(dy)*1.6){dx>0?next():prev();} });
})();

/* ================= settings ================= */
function applySettings(){
  const r=document.documentElement; r.dataset.theme=S.theme; r.dataset.pal=S.pal||DEF_PAL; r.dataset.pale=(S.pal||DEF_PAL)==='teal'?'':'1';
  r.style.setProperty('--fs',S.fs+'px'); r.style.setProperty('--lh',S.lh);
  r.style.setProperty('--font',`'${S.font}'`);
  r.style.setProperty('--measure',{s:'620px',m:'760px',l:'980px'}[S.measure]);
  document.querySelector('meta[name=theme-color]').content=getComputedStyle(r).getPropertyValue('--paper').trim()||'#fff';
  document.querySelectorAll('.content').forEach(c=>c.classList.toggle('justify',S.justify));
  document.body.classList.toggle('noanim',!S.anim);
  LS.set('settings',S);
}
function settingsHTML(){
  const seg=(k,opts)=>`<div class="seg">${opts.map(([v,l])=>`<button data-k="${k}" data-v="${v}" class="${String(S[k])===String(v)?'on':''}">${l}</button>`).join('')}</div>`;
  return `<div class="grab"></div><h3>⚙️ تنظیمات خواندن</h3>
   <div class="preview content ${S.justify?'justify':''}"><p style="margin:0">نمونه متن: <b>ثبات هیجانی</b> یعنی رفتار همسر قابل پیش‌بینی باشد.</p></div>
   <div class="srow"><label>حالت نمایش</label>${seg('theme',[['light','<span class="theme-dot" style="background:#fff"></span>روشن'],['sepia','<span class="theme-dot" style="background:#F3EAD8"></span>کاغذی'],['dark','<span class="theme-dot" style="background:#1D1A1F"></span>تیره'],['night','<span class="theme-dot" style="background:#121D33"></span>شب']])}</div>
   <div class="srow"><label>رنگ کتاب</label>${seg('pal',[...(KIND==='short'?[['teal','<span class="pal-dot" style="background:#0F766E"></span>سبز کتاب']]:[]),['rose','<span class="pal-dot" style="background:linear-gradient(135deg,#FBEAF0,#B4557A)"></span>صورتی ملایم'],['sky','<span class="pal-dot" style="background:linear-gradient(135deg,#E1EFFA,#2F78B4)"></span>آسمانی'],['navy','<span class="pal-dot" style="background:linear-gradient(135deg,#F3ECDB,#22386B)"></span>سرمه‌ای و طلایی'],['mint','<span class="pal-dot" style="background:linear-gradient(135deg,#DEF4EE,#1F8A7A)"></span>نعنایی']])}</div>
   <div class="srow"><label>قلم</label>${seg('font',[['Vazirmatn','<span style="font-family:Vazirmatn">وزیرمتن</span>'],['Noto Naskh Arabic','<span style="font-family:\'Noto Naskh Arabic\'">نسخ</span>'],['Tahoma','<span style="font-family:Tahoma">سیستم</span>']])}</div>
   <div class="srow"><label>اندازه متن</label><div class="sw"><span style="font-size:13px">آ</span><input type="range" min="14" max="28" step="1" value="${S.fs}" data-r="fs"><span style="font-size:22px">آ</span><output>${FA(S.fs)}</output></div></div>
   <div class="srow"><label>فاصله سطرها</label><div class="sw"><input type="range" min="1.5" max="2.6" step="0.1" value="${S.lh}" data-r="lh"><output>${FA(S.lh)}</output></div></div>
   <div class="srow"><label>پهنای ستون متن</label>${seg('measure',[['s','باریک'],['m','متوسط'],['l','پهن']])}</div>
   <div class="toggle"><span>تراز دوطرفه متن</span><input type="checkbox" data-c="justify" ${S.justify?'checked':''}></div>
   <div class="toggle"><span>جلوه‌ها و حرکت‌ها (ورق خوردن، نمایش تدریجی)</span><input type="checkbox" data-c="anim" ${S.anim?'checked':''}></div>
   <div class="toggle"><span>ورق زدن با ضربه روی لبه صفحه</span><input type="checkbox" data-c="edge" ${S.edge?'checked':''}></div>
   <div class="toggle"><span>حالت تمرکز (پنهان کردن نوارها)</span><input type="checkbox" id="focusT" ${document.getElementById('app').classList.contains('focus')?'checked':''}></div>
   ${PAID?`<div class="srow"><label>نسخه کامل</label>${account?`<div class="acct"><span>✅</span><div class="grow">وارد شده‌اید: <b>${esc(account.u)}</b></div><button class="btn" id="acOut">خروج</button></div>`:`<div class="acct"><span>🔒</span><div class="grow">از جلسه دوم به بعد به نام کاربری و رمز عبور نیاز دارید.</div><button class="btn primary" id="acIn">ورود</button></div>`}</div>`:''}
   <div class="srow"><label>پشتیبان پیشرفت (امتیازها، ستاره‌ها، نشانه‌ها، یادداشت‌ها و تنظیمات)</label>
     <div class="bk-note">پیش از باز کردن نسخه جدید کتاب، یا برای بردن پیشرفت به دستگاهی دیگر، یک فایل پشتیبان بگیرید و در نسخه جدید آن را بازیابی کنید.</div>
     <div class="cta" style="margin-top:8px"><button class="btn" id="bkSave">⬇️ ذخیره فایل پشتیبان</button><button class="btn" id="bkLoad">⬆️ بازیابی از فایل</button></div>
     <input type="file" id="bkFile" accept=".json,application/json,text/plain" hidden></div>
   <div class="cta"><button class="btn" id="setReset">بازگشت به پیش‌فرض</button><button class="btn primary" data-close>تمام</button></div>`;
}
function backupData(){ const pre='pmcb-'+KIND+'-', o={}; try{ for(let i=0;i<localStorage.length;i++){ const k=localStorage.key(i); if(k&&k.startsWith(pre)&&!k.startsWith(pre+'key:')&&k!==pre+'ck') o[k.slice(pre.length)]=localStorage.getItem(k); } }catch(e){} return {pmcBook:KIND,saved:new Date().toISOString(),data:o}; }
function saveBackup(){ const b=new Blob([JSON.stringify(backupData())],{type:'application/json'}); const a=document.createElement('a'); a.href=URL.createObjectURL(b); a.download='pmc-'+KIND+'-progress-backup.json'; document.body.appendChild(a); a.click(); setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove()},1500); toast('فایل پشتیبان ذخیره شد'); }
function loadBackup(f){ const r=new FileReader(); r.onload=()=>{ try{ const j=JSON.parse(r.result); if(!j||!j.data||(j.pmcBook&&j.pmcBook!==KIND)){ toast(j&&j.pmcBook?'این فایل مربوط به کتاب دیگر است':'فایل پشتیبان معتبر نیست'); return; } const pre='pmcb-'+KIND+'-'; Object.entries(j.data).forEach(([k,v])=>{ try{localStorage.setItem(pre+k,v)}catch(e){} }); toast('پیشرفت بازیابی شد'); setTimeout(()=>location.reload(),900); }catch(e){ toast('فایل پشتیبان معتبر نیست'); } }; r.readAsText(f); }
function openSettings(){
  const sh=$('#setSheet'); sh.innerHTML=settingsHTML(); openSheet(sh);
  sh.querySelectorAll('[data-k]').forEach(b=>b.onclick=()=>{S[b.dataset.k]=b.dataset.v;applySettings();refreshSet()});
  sh.querySelectorAll('[data-r]').forEach(r=>r.oninput=()=>{S[r.dataset.r]=+r.value;r.nextElementSibling.textContent=FA(r.value);applySettings();});
  sh.querySelectorAll('[data-c]').forEach(c=>c.onchange=()=>{S[c.dataset.c]=c.checked;applySettings();});
  $('#focusT').onchange=e=>toggleFocus(e.target.checked);
  $('#setReset').onclick=()=>{Object.assign(S,{theme:'light',font:'Vazirmatn',fs:18,lh:2,measure:'m',justify:true,anim:true,edge:true,pal:DEF_PAL});applySettings();refreshSet()};
  const ai=$('#acIn'); if(ai) ai.onclick=()=>{closeAll();setTimeout(openLogin,200)}; const ao=$('#acOut'); if(ao) ao.onclick=()=>{ if(confirm('از نسخه کامل روی این دستگاه خارج می‌شوید. ادامه می‌دهید؟')){closeAll();logout();} };
  $('#bkSave').onclick=saveBackup; $('#bkLoad').onclick=()=>$('#bkFile').click(); $('#bkFile').onchange=e=>{ if(e.target.files[0]) loadBackup(e.target.files[0]); };
  sh.querySelector('[data-close]').onclick=closeAll;
}
function refreshSet(){ const sc=$('#setSheet').scrollTop; openSettings(); $('#setSheet').scrollTop=sc; }
function toggleFocus(on){ $('#app').classList.toggle('focus',on); if(on) toast('برای خروج از حالت تمرکز، دو بار روی صفحه بزنید'); }

/* ================= drawer ================= */
let dTab='toc';
function openDrawer(t){ dTab=t||dTab; $('#drawer').classList.add('on'); $('#scrim').classList.add('on'); drawTab(); }
function drawTab(){
  document.querySelectorAll('#dtabs button').forEach(b=>b.classList.toggle('on',b.dataset.t===dTab));
  const d=$('#dbody');
  if(dTab==='toc'){
    d.innerHTML=`<div class="lst"><button data-go="0">🏠 جلد کتاب</button></div>`+B.sessions.map((s,si)=>{
      const items=pages.map((q,i)=>({q,i})).filter(o=>o.q.si===si);
      const open=pages[cur].si===si;
      return `<div class="tsess"><button data-acc><span class="num">${FA(s.n)}</span><span>${esc(s.title)}<br><small style="color:var(--muted);font-weight:500">${s.locked?'🔒 نسخه کامل':FA(sessPct(si))+'٪ · '+starHTML(stars(si))}</small></span><span class="ring" style="--p:${sessPct(si)}%"></span></button>
        <ul class="${open?'':'hidden'}">${items.map(o=>`<li><button data-go="${o.i}" class="${o.i===cur?'cur':''}"><span class="ck ${visited.has(o.q.id)?'v':''}"></span>${esc(o.q.type==='open'?'آغاز جلسه':o.q.type==='locked'?'🔒 ویژه نسخه کامل':o.q.title)}</button></li>`).join('')}</ul></div>`;
    }).join('')+`<div class="lst"><button data-go="${pages.length-1}">🏆 کارنامه من</button></div>`;
    d.querySelectorAll('[data-acc]').forEach(b=>b.onclick=()=>b.nextElementSibling.classList.toggle('hidden'));
  } else if(dTab==='bm'){
    d.innerHTML=bms.length?`<div class="lst">${bms.map(id=>{const i=pages.findIndex(p=>p.id===id);if(i<0)return'';const p=pages[i];return `<button data-go="${i}">🔖 ${esc(p.title)}<small>${esc(p.sub||'')}</small></button>`}).join('')}</div>`:`<div class="empty">هنوز صفحه‌ای نشانه‌گذاری نکرده‌اید.<br>با دکمه 🔖 بالای صفحه، صفحه‌های مهم را نشان کنید.</div>`;
  } else if(dTab==='notes'){
    const ks=Object.keys(notes).filter(k=>notes[k]&&notes[k].trim());
    d.innerHTML=ks.length?`<div class="lst">${ks.map(id=>{const i=pages.findIndex(p=>p.id===id);if(i<0)return'';return `<button data-go="${i}">📝 ${esc(pages[i].title)}<small>${esc(notes[id].slice(0,140))}</small></button>`}).join('')}</div>`:`<div class="empty">یادداشتی ندارید.<br>با دکمه ✏️ بالای هر صفحه، برداشت خودتان را بنویسید.</div>`;
  } else {
    d.innerHTML=`<div class="search"><input id="q" type="search" placeholder="جست‌وجو در کتاب…" aria-label="جست‌وجو"></div><div id="qr" class="lst"></div>`;
    const q=$('#q'); q.focus(); if(WEB) loadAll().then(()=>{ if(q.value.trim().length>=2) q.oninput(); }); q.oninput=()=>{
      const v=q.value.trim(); const out=$('#qr'); if(v.length<2){out.innerHTML='';return}
      const res=[]; pages.forEach((p,i)=>{ const t=textOf(p).replace(/\*\*/g,''); const j=t.indexOf(v); if(j>=0||(p.title||'').includes(v)) res.push({i,p,snip:j>=0?t.slice(Math.max(0,j-50),j+v.length+70):''}); });
      out.innerHTML=res.length?res.slice(0,60).map(r=>`<button data-go="${r.i}">${esc(r.p.title)}<small>${esc(r.p.sub||'')}</small>${r.snip?`<small>…${esc(r.snip).split(esc(v)).join(`<mark>${esc(v)}</mark>`)}…</small>`:''}</button>`).join(''):`<div class="empty">نتیجه‌ای پیدا نشد.</div>`;
      out.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>{closeAll();const t=+b.dataset.go;go(t,t>cur?1:-1)});
    };
  }
  d.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>{closeAll();const t=+b.dataset.go;go(t,t>cur?1:-1)});
}
function openSheet(sh){ closeAll(true); sh.classList.add('on'); $('#scrim').classList.add('on'); }
function closeAll(keepScrim){ document.querySelectorAll('.drawer,.bsheet').forEach(x=>x.classList.remove('on')); if(keepScrim!==true) $('#scrim').classList.remove('on'); }

/* ================= notes & bookmarks ================= */
function openNote(){
  const p=pages[cur], sh=$('#noteSheet');
  sh.innerHTML=`<div class="grab"></div><h3>✏️ یادداشت من</h3><div style="font-size:13px;color:var(--muted);margin-bottom:8px">${esc(p.title)}</div>
   <div class="notebox"><textarea id="noteT" placeholder="برداشت، پرسش یا نمونه‌ای از تجربه خودتان را بنویسید…">${esc(notes[p.id]||'')}</textarea></div>
   <div class="cta"><button class="btn primary" id="noteSave">ذخیره</button><button class="btn" data-close>بستن</button></div><p style="font-size:12px;color:var(--muted)">یادداشت‌ها فقط روی همین دستگاه ذخیره می‌شوند.</p>`;
  openSheet(sh);
  $('#noteSave').onclick=()=>{notes[p.id]=$('#noteT').value;LS.set('notes',notes);toast('یادداشت ذخیره شد');closeAll()};
  sh.querySelector('[data-close]').onclick=closeAll;
}
function toggleBm(){ const id=pages[cur].id; const i=bms.indexOf(id); if(i>=0){bms.splice(i,1);toast('نشانه برداشته شد')} else {bms.push(id);toast('صفحه نشانه‌گذاری شد 🔖')} LS.set('bms',bms); $('#bBook').classList.toggle('on',i<0); }
function openXP(){ const sh=$('#xpSheet'); sh.innerHTML=`<div class="grab"></div>`+reportHTML().replace('<button class="btn" id="resetProg">پاک کردن پیشرفت و امتیازها</button>','<button class="btn primary" data-close>بستن</button>'); openSheet(sh);
  sh.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>{closeAll();const t=+b.dataset.go;go(t,t>cur?1:-1)}); sh.querySelector('[data-close]').onclick=closeAll; }


/* ================= page checks & confidence (full book) ================= */
function checksHTML(p,sec){
  if(B.kind!=='full') return '';
  const ck=sec.chk||[]; const conf=(LS.get('conf',{})||{})[p.id]||0;
  const cards=ck.map((c,i)=>c.k==='c'
    ?`<div class="gcard" data-ci="${i}"><div class="gq"><span class="n">${FA(i+1)}</span><span>${inl(c.q)}</span></div><div class="opts">${shuffle(c.o.map((t,j)=>j),p.si*97+p.ci*13+i).map(j=>`<button class="opt" data-j="${j}">${inl(c.o[j])}</button>`).join('')}</div><div class="expl hidden"></div></div>`
    :`<div class="gcard" data-ci="${i}"><div class="gq"><span class="n">${FA(i+1)}</span><span>${inl(c.x)}</span></div><div class="tfb"><button data-v="1">✓ درست</button><button data-v="0">✗ نادرست</button></div><div class="expl hidden"></div></div>`).join('');
  return `<div class="pchk" data-noswipe>${ck.length?`<div class="ph">✋ بررسی سریع <small>هر پاسخ درست +۵ امتیاز</small></div>${cards}`:''}
    <div class="conf"><div class="grow">این صفحه را چقدر فهمیدید؟</div>${[[1,'😕 نیاز به مرور'],[2,'🙂 تقریباً'],[3,'🤩 کامل']].map(([v,l])=>`<button data-cf="${v}" class="${conf===v?'on':''}">${l}</button>`).join('')}</div></div>`;
}
function initChecks(el,p){
  if(B.kind!=='full') return;
  const sec=B.sessions[p.si].secs[p.ci], ck=sec.chk||[];
  el.querySelectorAll('.pchk .gcard').forEach(card=>{ const i=+card.dataset.ci, c=ck[i]; let done=false;
    const fin=(ok,okBtnSel,b)=>{ done=true; card.querySelectorAll('button').forEach(o=>o.disabled=true); card.querySelectorAll(okBtnSel).forEach(o=>o.classList.add('ok')); if(!ok) b.classList.add('bad');
      const ex=card.querySelector('.expl'); ex.classList.remove('hidden'); ex.innerHTML=`<b>${ok?'آفرین!':'نه کاملاً.'}</b> ${inl(c.e||'')}`;
      if(ok) award(`pc:${p.id}:${i}`,5,'+۵'); };
    if(c.k==='c') card.querySelectorAll('.opt').forEach(b=>b.onclick=()=>{ if(done) return; fin(+b.dataset.j===c.a,`.opt[data-j="${c.a}"]`,b); });
    else card.querySelectorAll('.tfb button').forEach(b=>b.onclick=()=>{ if(done) return; fin((b.dataset.v==='1')===c.a,`.tfb button[data-v="${c.a?1:0}"]`,b); });
  });
  el.querySelectorAll('[data-cf]').forEach(b=>b.onclick=()=>{ const cf=LS.get('conf',{})||{}; cf[p.id]=+b.dataset.cf; LS.set('conf',cf);
    el.querySelectorAll('[data-cf]').forEach(x=>x.classList.toggle('on',x===b)); award('conf:'+p.id,2);
    toast(+b.dataset.cf===1?'این صفحه به فهرست «برای مرور» در کارنامه اضافه شد':'ثبت شد'); });
}
function reviewHTML(){
  if(B.kind!=='full') return '';
  const cf=LS.get('conf',{})||{}; const list=pages.map((p,i)=>({p,i})).filter(o=>cf[o.p.id]===1);
  return `<div class="sec-kicker" style="margin-top:18px">📌 برای مرور</div>`+(list.length?`<div class="lst">${list.map(o=>`<button data-go="${o.i}">${esc(o.p.title)}<small>${esc(o.p.sub||'')}</small></button>`).join('')}</div>`
    :`<p class="empty" style="padding:6px">صفحه‌هایی که در پایانشان «😕 نیاز به مرور» را بزنید، اینجا جمع می‌شوند.</p>`);
}
/* ================= gamification ================= */
function updXP(){ $('#xpVal').textContent=FA(prog.xp); const x=$('#bXP'); if(x){ x.classList.remove('bump'); void x.offsetWidth; x.classList.add('bump'); } }
function award(key,pts,msg){ if(prog.aw[key]) return false; prog.aw[key]=1; prog.xp+=pts; LS.set('prog',prog); updXP(); if(msg) toast(msg); return true; }
function toast(m){ const t=$('#toast'); t.textContent=m; t.classList.add('show'); clearTimeout(toast._t); toast._t=setTimeout(()=>t.classList.remove('show'),2200); }
function shuffle(a,seed){ a=a.slice(); let s=seed||7; for(let i=a.length-1;i>0;i--){ s=(s*9301+49297)%233280; const j=Math.floor(s/233280*(i+1)); [a[i],a[j]]=[a[j],a[i]]; } return a; }
function confetti(){
  const c=$('#confetti'), x=c.getContext('2d'); c.width=innerWidth; c.height=innerHeight;
  const cols=['#9D174D','#C8963E','#F2B705','#0E9F8E','#6D4AFF','#E0344B'];
  const ps=Array.from({length:140},()=>({x:innerWidth/2,y:innerHeight/3,vx:(Math.random()-.5)*14,vy:Math.random()*-12-3,s:Math.random()*7+4,c:cols[Math.random()*cols.length|0],r:Math.random()*6,vr:(Math.random()-.5)*.3}));
  let f=0; (function tick(){ x.clearRect(0,0,c.width,c.height); ps.forEach(p=>{p.x+=p.vx;p.y+=p.vy;p.vy+=.35;p.vx*=.99;p.r+=p.vr;x.save();x.translate(p.x,p.y);x.rotate(p.r);x.fillStyle=p.c;x.fillRect(-p.s/2,-p.s/3,p.s,p.s*.6);x.restore()}); if(++f<110) requestAnimationFrame(tick); else x.clearRect(0,0,c.width,c.height); })();
}
function setRes(n,k,v){ prog.res[n]=Object.assign({},prog.res[n]||{},{[k]:v}); LS.set('prog',prog); }

function initAct(el,si){
  const s=B.sessions[si], A=s.act||{}, n=s.n;
  const tabs=[]; if(A.q&&A.q.length) tabs.push(['q','🎯 آزمون']); if(A.tf&&A.tf.length) tabs.push(['tf','⚖️ درست یا نادرست']);
  if((A.fc&&A.fc.length)||(s.gl&&s.gl.length)) tabs.push(['fc','🃏 فلش‌کارت']); if(A.m&&A.m.length) tabs.push(['m','🧩 جورچین']);
  if(A.cat) tabs.push(['cat','🗂️ دسته‌بندی']);
  if(A.cs&&A.cs.length) tabs.splice(2,0,['cs','🩺 موقعیت مشاوره']);
  if(B.kind==='full'&&s.wu&&s.wu.length) tabs.unshift(['wu','🔁 پیش‌بینی‌ها']);
  if(A.fb&&A.fb.length) tabs.push(['fb','✏️ جای خالی']);
  if(A.seq&&A.seq.i&&A.seq.i.length>2) tabs.push(['seq','🔢 ترتیب']);
  if(B.kind==='full'&&s.gl&&s.gl.length>=4) tabs.push(['mem','🧠 حافظه']);
  if(B.kind==='full'&&((A.q||[]).length+(A.tf||[]).length)>=6) tabs.push(['spd','⚡ مسابقه سرعت']);
  if(A.ref) tabs.push(['ref','🪞 بازتاب']);
  const tb=el.querySelector('#actTabs'), box=el.querySelector('#gameBox');
  const R=()=>prog.res[n]||{};
  const doneMark=k=>({wu:R().wud,cs:R().csd,fb:R().fbd,seq:R().seq,mem:prog.aw['mem:'+n],spd:R().spd!=null,q:prog.res[n]&&prog.res[n].qd,tf:prog.res[n]&&prog.res[n].tfd,fc:prog.aw['fc:'+n],m:prog.res[n]&&prog.res[n].m,cat:prog.res[n]&&prog.res[n].c,ref:prog.aw['ref:'+n]}[k]);
  function drawTabs(on){ tb.innerHTML=tabs.map(([k,l])=>`<button data-k="${k}" class="${k===on?'on':''}">${l}${doneMark(k)?'<span class="dot"></span>':''}</button>`).join(''); tb.querySelectorAll('button').forEach(b=>b.onclick=()=>show(b.dataset.k)); }
  function show(k){ drawTabs(k); clearInterval(spdT); ({q:quiz,tf:tfGame,fc:flash,m:match,cat:cats,ref:refl,cs:cases,fb:blanks,wu:predictions,seq:order,mem:memory,spd:speed})[k](); }
  let spdT=null;
  const after=()=>{ drawTabs(tb.querySelector('.on').dataset.k); const sb=el.querySelector('.scorebar .stars'); if(sb) sb.outerHTML=starHTML(stars(si)); };

  function quiz(){
    let ans={}; const qs=A.q;
    box.innerHTML=`<div class="scorebar"><div class="grow"><div style="font-weight:800">امتیاز آزمون</div><div class="mini"><i id="qbar"></i></div></div><b id="qsc">۰/${FA(qs.length)}</b></div>`+
      qs.map((q,i)=>{ const order=shuffle(q.o.map((t,j)=>j),n*31+i); return `<div class="gcard" data-i="${i}"><div class="gq"><span class="n">${FA(i+1)}</span><span>${inl(q.q)}</span></div><div class="opts">${order.map(j=>`<button class="opt" data-j="${j}">${inl(q.o[j])}</button>`).join('')}</div><div class="expl hidden"></div></div>`}).join('')+
      `<div class="cta"><button class="btn" id="qRetry">از نو</button></div>`;
    box.querySelectorAll('.gcard').forEach(card=>{ const i=+card.dataset.i, q=qs[i];
      card.querySelectorAll('.opt').forEach(b=>b.onclick=()=>{ if(ans[i]!=null) return; const j=+b.dataset.j; ans[i]=j===q.a;
        card.querySelectorAll('.opt').forEach(o=>{o.disabled=true; if(+o.dataset.j===q.a) o.classList.add('ok');}); if(j!==q.a) b.classList.add('bad');
        const ex=card.querySelector('.expl'); ex.classList.remove('hidden'); ex.innerHTML=`<b>${j===q.a?'آفرین! درست است.':'نه کاملاً.'}</b> ${inl(q.e||'')}`;
        if(j===q.a) award(`q:${n}:${i}`,10);
        const c=Object.values(ans).filter(Boolean).length; box.querySelector('#qsc').textContent=`${FA(c)}/${FA(qs.length)}`; box.querySelector('#qbar').style.width=(100*c/qs.length)+'%';
        if(Object.keys(ans).length===qs.length){ const r=c/qs.length; const best=Math.max(r,(prog.res[n]||{}).q||0); setRes(n,'q',best); setRes(n,'qd',1);
          if(r>=0.8){confetti();toast(`عالی! ${FA(Math.round(r*100))}٪ 🎉`)} else toast(`نتیجه شما: ${FA(Math.round(r*100))}٪`); after(); }
      }); });
    box.querySelector('#qRetry').onclick=quiz;
  }
  function tfGame(){
    let ans={}; const it=A.tf;
    box.innerHTML=`<div class="scorebar"><div class="grow"><div style="font-weight:800">درست یا نادرست؟</div><div class="mini"><i id="tbar"></i></div></div><b id="tsc">۰/${FA(it.length)}</b></div>`+
      it.map((t,i)=>`<div class="gcard" data-i="${i}"><div class="gq"><span class="n">${FA(i+1)}</span><span>${inl(t.x)}</span></div><div class="tfb"><button data-v="1">✓ درست</button><button data-v="0">✗ نادرست</button></div><div class="expl hidden"></div></div>`).join('');
    box.querySelectorAll('.gcard').forEach(card=>{ const i=+card.dataset.i, t=it[i];
      card.querySelectorAll('.tfb button').forEach(b=>b.onclick=()=>{ if(ans[i]!=null) return; const v=b.dataset.v==='1'; ans[i]=v===t.a;
        card.querySelectorAll('.tfb button').forEach(o=>{o.disabled=true; if((o.dataset.v==='1')===t.a) o.classList.add('ok')}); if(v!==t.a) b.classList.add('bad');
        const ex=card.querySelector('.expl'); ex.classList.remove('hidden'); ex.innerHTML=`<b>${v===t.a?'درست گفتید.':'پاسخ درست: '+(t.a?'درست':'نادرست')}</b> ${inl(t.e||'')}`;
        if(v===t.a) award(`tf:${n}:${i}`,5);
        const c=Object.values(ans).filter(Boolean).length; box.querySelector('#tsc').textContent=`${FA(c)}/${FA(it.length)}`; box.querySelector('#tbar').style.width=(100*c/it.length)+'%';
        if(Object.keys(ans).length===it.length){ setRes(n,'tfd',1); after(); if(c===it.length){confetti();toast('همه را درست گفتید! 🎉')} }
      }); });
  }
  function flash(){
    const cards=(A.fc&&A.fc.length?A.fc:s.gl); let k=0; const seen=new Set();
    box.innerHTML=`<div class="gcard" data-noswipe><div class="flip" id="fl"><div class="in"><div class="fa" id="fa"></div><div class="fb" id="fb"></div></div></div>
      <div class="fcnav"><button class="btn" id="fP">→ قبلی</button><b id="fN"></b><button class="btn" id="fX">بعدی ←</button></div></div>
      <p class="empty" style="padding:6px">برای دیدن معنا روی کارت بزنید. با دیدن همه کارت‌ها ۱۰ امتیاز می‌گیرید.</p>`;
    const fl=box.querySelector('#fl');
    function drawC(){ fl.classList.remove('f'); setTimeout(()=>{ box.querySelector('#fa').innerHTML=`${inl(cards[k][0])}<small>برای برگرداندن بزنید</small>`; box.querySelector('#fb').innerHTML=inl(cards[k][1]); },fl.classList.contains('f')?300:0); box.querySelector('#fN').textContent=`${FA(k+1)} / ${FA(cards.length)}`; }
    fl.onclick=()=>{ fl.classList.toggle('f'); seen.add(k); if(seen.size===cards.length && award('fc:'+n,10,'همه کارت‌ها را مرور کردید! +۱۰')) after(); };
    box.querySelector('#fX').onclick=()=>{k=(k+1)%cards.length;drawC()}; box.querySelector('#fP').onclick=()=>{k=(k-1+cards.length)%cards.length;drawC()};
    drawC();
  }
  function match(){
    const pr=A.m; const L=shuffle(pr.map((p,i)=>i),n*7+1), R=shuffle(pr.map((p,i)=>i),n*13+5); let sel=null, done=0, miss=0;
    box.innerHTML=`<div class="scorebar"><div class="grow"><div style="font-weight:800">هر مفهوم را به توضیح درستش وصل کنید</div><div style="font-size:12px;color:var(--muted)">اول یک خانه از ستون راست، سپس جفتش را از ستون چپ بزنید.</div></div><b id="mS">۰/${FA(pr.length)}</b></div>
      <div class="match" data-noswipe><div class="col">${L.map(i=>`<button class="mt" data-s="L" data-i="${i}">${inl(pr[i][0])}</button>`).join('')}</div><div class="col">${R.map(i=>`<button class="mt" data-s="R" data-i="${i}">${inl(pr[i][1])}</button>`).join('')}</div></div>
      <div class="cta"><button class="btn" id="mRe">از نو</button></div>`;
    box.querySelectorAll('.mt').forEach(b=>b.onclick=()=>{ if(b.classList.contains('done')) return;
      if(!sel||sel.dataset.s===b.dataset.s){ box.querySelectorAll('.mt.sel').forEach(x=>x.classList.remove('sel')); sel=b; b.classList.add('sel'); return; }
      if(sel.dataset.i===b.dataset.i){ [sel,b].forEach(x=>{x.classList.remove('sel');x.classList.add('done')}); done++; box.querySelector('#mS').textContent=`${FA(done)}/${FA(pr.length)}`;
        if(done===pr.length){ setRes(n,'m',1); award('m:'+n,20,miss===0?'بی‌خطا! +۲۰ 🎉':'جورچین کامل شد! +۲۰'); confetti(); after(); } }
      else { miss++; [sel,b].forEach(x=>{x.classList.remove('shake');void x.offsetWidth;x.classList.add('shake')}); sel.classList.remove('sel'); }
      sel=null; });
    box.querySelector('#mRe').onclick=match;
  }
  function cats(){
    const C=A.cat; const items=shuffle(C.i.map((x,i)=>i),n*17+3); let sel=null, done=0;
    box.innerHTML=`<div class="scorebar"><div class="grow"><div style="font-weight:800">${inl(C.t)}</div><div style="font-size:12px;color:var(--muted)">یک مورد را بزنید، سپس دسته درستش را انتخاب کنید.</div></div><b id="cS">۰/${FA(C.i.length)}</b></div>
      <div class="gcard" data-noswipe><div class="chips" id="pool">${items.map(i=>`<button class="chipi" data-i="${i}">${inl(C.i[i][0])}</button>`).join('')}</div></div>
      <div class="buckets" data-noswipe>${C.b.map((b,j)=>`<div class="bucket" data-j="${j}"><h4>${inl(b)}</h4><div class="chips"></div></div>`).join('')}</div>
      <div class="cta"><button class="btn" id="cRe">از نو</button></div>`;
    box.querySelectorAll('#pool .chipi').forEach(c=>c.onclick=()=>{ box.querySelectorAll('.chipi.sel').forEach(x=>x.classList.remove('sel')); sel=c; c.classList.add('sel'); box.querySelectorAll('.bucket').forEach(b=>b.classList.add('hot')); });
    box.querySelectorAll('.bucket').forEach(bk=>bk.onclick=()=>{ if(!sel) return; box.querySelectorAll('.bucket').forEach(b=>b.classList.remove('hot'));
      const i=+sel.dataset.i, j=+bk.dataset.j;
      if(C.i[i][1]===j){ sel.classList.remove('sel'); sel.classList.add('placed'); sel.onclick=null; bk.querySelector('.chips').appendChild(sel); done++; box.querySelector('#cS').textContent=`${FA(done)}/${FA(C.i.length)}`;
        if(done===C.i.length){ setRes(n,'c',1); award('cat:'+n,20,'دسته‌بندی کامل شد! +۲۰'); confetti(); after(); } }
      else { bk.classList.remove('shake'); void bk.offsetWidth; bk.classList.add('shake'); toast('این دسته درست نیست؛ دوباره فکر کنید'); sel.classList.remove('sel'); }
      sel=null; });
    box.querySelector('#cRe').onclick=cats;
  }
  function refl(){
    const key='ref-'+n;
    box.innerHTML=`<div class="gcard"><div class="gq"><span class="n">🪞</span><span>${inl(A.ref)}</span></div><textarea class="refl" id="rT" placeholder="پاسخ خودتان را بنویسید…">${esc(LS.get(key,''))}</textarea>
      <div class="cta"><button class="btn primary" id="rS">ذخیره بازتاب</button></div><p style="font-size:12px;color:var(--muted)">نوشتن برداشت شخصی، یادگیری را ماندگار می‌کند. این متن فقط روی همین دستگاه می‌ماند.</p></div>`;
    box.querySelector('#rS').onclick=()=>{ const v=box.querySelector('#rT').value; LS.set(key,v); if(v.trim().length>20){ award('ref:'+n,10,'بازتاب ذخیره شد! +۱۰'); after(); } else toast('ذخیره شد'); };
  }

  function predictions(){
    const W=s.wu, my=(LS.get('wu',{})||{})[n]||{}; let right=0, answered=0;
    box.innerHTML=`<div class="scorebar"><div class="grow"><div style="font-weight:800">پیش‌بینی‌های شما در «گرم کردن ذهن»</div><div style="font-size:12px;color:var(--muted)">حالا که جلسه را خوانده‌اید، ببینید فکرتان کجا عوض شد.</div></div><b id="wuS"></b></div>`+
      W.map((w,i)=>{ const g=my[i]; if(g!=null){answered++; if(g===w.a) right++;}
        return `<div class="gcard"><div class="gq"><span class="n">${FA(i+1)}</span><span>${inl(w.x)}</span></div><div class="wures">${g==null?'شما پیش‌بینی نکرده بودید.':`پیش‌بینی شما: <b>${g?'موافقم':'مخالفم'}</b> · پاسخ درست: <b class="${g===w.a?'ok':'no'}">${w.a?'درست است':'نادرست است'}</b> ${g===w.a?'✅':'🔄'}`}<br>${inl(w.e||'')}</div></div>`; }).join('')+
      (answered?'':`<div class="cta"><button class="btn" data-go="${pages.findIndex(q=>q.id===`s${n}-w`)}">رفتن به گرم کردن ذهن</button></div>`);
    box.querySelector('#wuS').textContent=`${FA(right)}/${FA(W.length)}`;
    box.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>{const t=+b.dataset.go;go(t,-1)});
    if(answered===W.length){ setRes(n,'wud',1); if(award('wuR:'+n,5+right*2,`${FA(right)} پیش‌بینی درست! +${FA(5+right*2)}`)&&right===W.length) confetti(); }
  }
  function cases(){
    let ans={}; const it=A.cs;
    box.innerHTML=`<div class="scorebar"><div class="grow"><div style="font-weight:800">شما مشاور هستید؛ بهترین کار چیست؟</div><div class="mini"><i id="cbar"></i></div></div><b id="csc">۰/${FA(it.length)}</b></div>`+
      it.map((c,i)=>`<div class="gcard" data-i="${i}"><div class="case"><span class="tag">🩺 موقعیت ${FA(i+1)}</span><br>${inl(c.s)}</div><div class="gq"><span class="n">؟</span><span>${inl(c.q)}</span></div><div class="opts">${shuffle(c.o.map((t,j)=>j),n*53+i).map(j=>`<button class="opt" data-j="${j}">${inl(c.o[j])}</button>`).join('')}</div><div class="expl hidden"></div></div>`).join('')+
      `<div class="cta"><button class="btn" id="csRe">از نو</button></div>`;
    box.querySelectorAll('.gcard').forEach(card=>{ const i=+card.dataset.i, c=it[i];
      card.querySelectorAll('.opt').forEach(b=>b.onclick=()=>{ if(ans[i]!=null) return; const j=+b.dataset.j; ans[i]=j===c.a;
        card.querySelectorAll('.opt').forEach(o=>{o.disabled=true; if(+o.dataset.j===c.a) o.classList.add('ok')}); if(j!==c.a) b.classList.add('bad');
        const ex=card.querySelector('.expl'); ex.classList.remove('hidden'); ex.innerHTML=`<b>${j===c.a?'تصمیم درستی گرفتید.':'بهترین انتخاب این نبود.'}</b> ${inl(c.e||'')}`;
        if(j===c.a) award(`cs:${n}:${i}`,15,'+۱۵');
        const k=Object.values(ans).filter(Boolean).length; box.querySelector('#csc').textContent=`${FA(k)}/${FA(it.length)}`; box.querySelector('#cbar').style.width=(100*k/it.length)+'%';
        if(Object.keys(ans).length===it.length){ setRes(n,'csd',1); if(k===it.length){confetti();toast('همه موقعیت‌ها را درست مدیریت کردید! 🎉')} after(); }
      }); });
    box.querySelector('#csRe').onclick=cases;
  }
  function blanks(){
    const it=A.fb; let ok=0; const tries={};
    box.innerHTML=`<div class="scorebar"><div class="grow"><div style="font-weight:800">جای خالی را با واژه درست پر کنید</div><div class="mini"><i id="bbar"></i></div></div><b id="bsc">۰/${FA(it.length)}</b></div>`+
      it.map((f,i)=>{ const opts=shuffle([f.a,...f.d],n*41+i); const [x1,x2]=f.x.split('___');
        return `<div class="gcard" data-i="${i}"><div class="gq" style="display:block;line-height:2.3">${inl(x1)}<span class="blank" id="bl${i}">؟</span>${inl(x2||'')}</div><div class="chips" data-noswipe>${opts.map(o=>`<button class="chipi" data-v="${esc(o)}">${inl(o)}</button>`).join('')}</div></div>`}).join('');
    box.querySelectorAll('.gcard').forEach(card=>{ const i=+card.dataset.i, f=it[i]; let done=false;
      card.querySelectorAll('.chipi').forEach(b=>b.onclick=()=>{ if(done) return; tries[i]=(tries[i]||0)+1;
        if(b.dataset.v===f.a){ done=true; const bl=card.querySelector('.blank'); bl.textContent=f.a; bl.classList.add('ok'); b.classList.add('placed'); card.querySelectorAll('.chipi').forEach(x=>x.disabled=true);
          if(tries[i]===1) award(`fb:${n}:${i}`,5,'+۵'); ok++; box.querySelector('#bsc').textContent=`${FA(ok)}/${FA(it.length)}`; box.querySelector('#bbar').style.width=(100*ok/it.length)+'%';
          if(ok===it.length){ setRes(n,'fbd',1); confetti(); toast('همه جاهای خالی پر شد! 🎉'); after(); } }
        else { b.classList.remove('shake'); void b.offsetWidth; b.classList.add('shake'); b.disabled=true; } }); });
  }
  function order(){
    const Q=A.seq; const pool=shuffle(Q.i.map((x,i)=>i),n*29+7); let step=0, miss=0;
    box.innerHTML=`<div class="scorebar"><div class="grow"><div style="font-weight:800">${inl(Q.t)}</div><div style="font-size:12px;color:var(--muted)">مرحله‌ها را به ترتیب درست بزنید.</div></div><b id="oS">۰/${FA(Q.i.length)}</b></div>
      <ol class="seqout" id="oOut"></ol><div class="gcard" data-noswipe><div class="chips" id="oPool">${pool.map(i=>`<button class="chipi" data-i="${i}">${inl(Q.i[i])}</button>`).join('')}</div></div>
      <div class="cta"><button class="btn" id="oRe">از نو</button></div>`;
    box.querySelectorAll('#oPool .chipi').forEach(b=>b.onclick=()=>{ const i=+b.dataset.i;
      if(i===step){ const li=document.createElement('li'); li.innerHTML=inl(Q.i[i]); box.querySelector('#oOut').appendChild(li); b.remove(); step++; box.querySelector('#oS').textContent=`${FA(step)}/${FA(Q.i.length)}`;
        if(step===Q.i.length){ setRes(n,'seq',1); award('seq:'+n,20,miss===0?'ترتیب بی‌خطا! +۲۰ 🎉':'ترتیب کامل شد! +۲۰'); confetti(); after(); } }
      else { miss++; b.classList.remove('shake'); void b.offsetWidth; b.classList.add('shake'); toast('این مرحله، مرحله بعدی نیست'); } });
    box.querySelector('#oRe').onclick=order;
  }
  function memory(){
    const pairs=s.gl.slice().sort((a,b)=>a[1].length-b[1].length).slice(0,6);
    const shortT=t=>t.replace(/\s*\([^)]*\)\s*/g,' ').trim();
    const cards=shuffle(pairs.flatMap((p,i)=>[{i,t:shortT(p[0]),k:'t'},{i,t:p[1],k:'m'}]),n*61+3); let open=[], done=0, moves=0, lock=false;
    box.innerHTML=`<div class="scorebar"><div class="grow"><div style="font-weight:800">هر اصطلاح را با معنایش جفت کنید</div><div style="font-size:12px;color:var(--muted)">دو کارت را برگردانید؛ اگر جفت بودند، باز می‌مانند.</div></div><b id="mmS">حرکت: ۰</b></div>
      <div class="memg" data-noswipe>${cards.map((c,j)=>`<button class="memc ${c.k}" data-j="${j}"><i>${c.k==='t'?'📘':'💬'}</i><span>${inl(c.t)}</span></button>`).join('')}</div>
      <div class="cta"><button class="btn" id="mmRe">از نو</button></div>`;
    box.querySelectorAll('.memc').forEach(b=>b.onclick=()=>{ if(lock||b.classList.contains('up')||b.classList.contains('done')) return; b.classList.add('up'); open.push(b);
      if(open.length===2){ moves++; box.querySelector('#mmS').textContent='حرکت: '+FA(moves); const [x,y]=open, cx=cards[+x.dataset.j], cy=cards[+y.dataset.j];
        if(cx.i===cy.i&&cx.k!==cy.k){ [x,y].forEach(e=>{e.classList.remove('up');e.classList.add('done')}); open=[]; done++;
          if(done===pairs.length){ award('mem:'+n,20,`همه جفت‌ها پیدا شد در ${FA(moves)} حرکت! +۲۰`); setRes(n,'mem',moves); confetti(); after(); } }
        else { lock=true; setTimeout(()=>{ [x,y].forEach(e=>e.classList.remove('up')); open=[]; lock=false; },900); } } });
    box.querySelector('#mmRe').onclick=memory;
  }
  function speed(){
    const items=[...(A.q||[]).map(q=>({k:'c',...q})),...(A.tf||[]).map(t=>({k:'t',...t}))];
    const best=R().spd;
    box.innerHTML=`<div class="gcard spd"><div style="font-size:40px">⚡</div><div style="font-weight:800;font-size:17px">مسابقه سرعت: ۶۰ ثانیه</div>
      <p style="color:var(--muted);line-height:2;margin:6px 0 12px">به هر تعداد پرسش که می‌توانید، درست پاسخ دهید. هر پاسخ درست یک امتیاز دارد.${best!=null?`<br>بهترین رکورد شما: <b>${FA(best)}</b>`:''}</p>
      <button class="btn primary" id="spGo">شروع</button></div>`;
    box.querySelector('#spGo').onclick=()=>{
      let t=60, sc=0, streak=0, order=shuffle(items.map((x,i)=>i),Date.now()%9973), k=0;
      box.innerHTML=`<div class="gcard spd" data-noswipe><div class="clock" id="spC">۶۰</div><div class="streak" id="spS">امتیاز: ۰</div><div class="q" id="spQ"></div><div id="spA"></div></div>`;
      const draw=()=>{ if(k>=order.length){ order=shuffle(items.map((x,i)=>i),k*31+7); k=0; } const it=items[order[k]];
        box.querySelector('#spQ').innerHTML=inl(it.k==='c'?it.q:it.x);
        box.querySelector('#spA').innerHTML=it.k==='c'?`<div class="opts">${shuffle(it.o.map((x,j)=>j),k*7+3).map(j=>`<button class="opt" data-j="${j}">${inl(it.o[j])}</button>`).join('')}</div>`
          :`<div class="tfb"><button data-v="1">✓ درست</button><button data-v="0">✗ نادرست</button></div>`;
        box.querySelectorAll('#spA button').forEach(b=>b.onclick=()=>{ const ok=it.k==='c'?(+b.dataset.j===it.a):((b.dataset.v==='1')===it.a);
          if(ok){ sc++; streak++; } else streak=0; b.classList.add(ok?'ok':'bad');
          box.querySelector('#spS').textContent=`امتیاز: ${FA(sc)}`+(streak>=3?` · 🔥 ${FA(streak)} پشت سر هم`:'');
          box.querySelectorAll('#spA button').forEach(x=>x.disabled=true); setTimeout(()=>{ k++; if(t>0) draw(); },ok?250:700); }); };
      draw();
      spdT=setInterval(()=>{ t--; const c=box.querySelector('#spC'); if(!c){clearInterval(spdT);return} c.textContent=FA(t);
        if(t<=0){ clearInterval(spdT); const prev=R().spd; setRes(n,'spd',Math.max(sc,prev||0)); if(sc>=5) award('spd:'+n,15,'+۱۵');
          box.innerHTML=`<div class="gcard spd"><div style="font-size:44px">${sc>=8?'🏆':sc>=5?'🎉':'⏱'}</div><div style="font-weight:800;font-size:18px">امتیاز شما: ${FA(sc)}</div>
            <p style="color:var(--muted);line-height:2">${prev!=null&&sc>prev?'رکورد تازه! 🥳':prev!=null?'بهترین رکورد: '+FA(Math.max(sc,prev)):''}</p><div class="cta"><button class="btn primary" id="spAgain">دوباره</button></div></div>`;
          if(sc>=8) confetti(); box.querySelector('#spAgain').onclick=speed; after(); } },1000);
    };
  }
  if(tabs.length) show(tabs[0][0]);
}

boot();
/* ================= bind ================= */
function bindUI(){
  $('#bNext').onclick=next; $('#bPrev').onclick=prev; $('#bNextS').onclick=nextS; $('#bPrevS').onclick=prevS; $('#bMap').onclick=openMap;
  $('#scrub').oninput=e=>{ $('#pgInfo').textContent=`صفحه ${FA(+e.target.value+1)}: ${pages[+e.target.value].title}`; };
  $('#scrub').onchange=e=>{ const t=+e.target.value; go(t,t>cur?1:-1); };
  $('#bMenu').onclick=()=>openDrawer('toc'); $('#bSet').onclick=openSettings; $('#bNote').onclick=openNote; $('#bBook').onclick=toggleBm; $('#bXP').onclick=openXP;
  $('#scrim').onclick=closeAll; document.querySelectorAll('[data-close]').forEach(b=>b.onclick=closeAll);
  document.querySelectorAll('#dtabs button').forEach(b=>b.onclick=()=>{dTab=b.dataset.t;drawTab()});
  document.addEventListener('keydown',e=>{ if(e.target.closest('input,textarea')) return;
    if(e.key==='ArrowLeft'&&e.shiftKey){e.preventDefault();nextS()} else if(e.key==='ArrowRight'&&e.shiftKey){e.preventDefault();prevS()} else if(e.key==='ArrowLeft'){e.preventDefault();next()} else if(e.key==='ArrowRight'){e.preventDefault();prev()} else if(e.key==='Escape') closeAll(); });
  let lastTap=0; $('#stage').addEventListener('click',e=>{ if(e.target.closest('button,a,input,textarea,select,label,.tbl,[data-noswipe],.gcard,.opt,.mt,.chipi,.bucket,.flash,#gameBox')){lastTap=0;return;} const t=Date.now(); if(t-lastTap<320){ toggleFocus(!$('#app').classList.contains('focus')); lastTap=0; return; } lastTap=t;
    if(S.edge){ const W=window.innerWidth, x=e.clientX, z=Math.min(70,W*.14); const side=x<z?'l':x>W-z?'r':null;
      if(side){ setTimeout(()=>{ if(lastTap!==t) return; const g=$('#eg'+(side==='l'?'L':'R')); g.classList.add('on'); setTimeout(()=>g.classList.remove('on'),260); side==='l'?next():prev(); },330); } } });
  /* copy protection */
  const allowSel=t=>t&&t.closest&&t.closest('input,textarea');
  ['copy','cut'].forEach(ev=>document.addEventListener(ev,e=>{ if(allowSel(e.target)) return; e.preventDefault(); toast('کپی کردن از این کتاب مجاز نیست'); }));
  document.addEventListener('contextmenu',e=>{ if(!allowSel(e.target)) e.preventDefault(); });
  document.addEventListener('selectstart',e=>{ if(!allowSel(e.target)) e.preventDefault(); });
  document.addEventListener('dragstart',e=>{ if(!allowSel(e.target)) e.preventDefault(); });
  document.addEventListener('keydown',e=>{ const k=(e.key||'').toLowerCase(); if((e.ctrlKey||e.metaKey)&&['c','x','a','s','p','u'].includes(k)&&!allowSel(e.target)){ e.preventDefault(); if(k==='c'||k==='x') toast('کپی کردن از این کتاب مجاز نیست'); } });
  window.addEventListener('beforeprint',()=>toast('چاپ این کتاب مجاز نیست'));
}
})();

;['#app','#stage'].forEach(sel=>{const el=document.querySelector(sel);if(el)el.addEventListener('scroll',()=>{el.scrollTop=0;el.scrollLeft=0;});});
