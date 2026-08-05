function confirmClose(){return confirm('Закрыть текущую кассовую смену? Новая смена автоматически открыта не будет.')}
function showTab(name){document.querySelectorAll('[data-tab]').forEach(x=>x.hidden=x.dataset.tab!==name);document.querySelectorAll('[data-tab-btn]').forEach(x=>x.classList.toggle('active',x.dataset.tabBtn===name))}
function filterShiftHistory(filter){let visible=0;document.querySelectorAll('[data-shift-row]').forEach(row=>{const show=filter==='all'||row.dataset.event===filter||row.dataset.source===filter;row.hidden=!show;if(show)visible++});document.querySelectorAll('[data-shift-filter]').forEach(x=>x.classList.toggle('active',x.dataset.shiftFilter===filter));const empty=document.querySelector('[data-filter-empty]');if(empty)empty.hidden=visible!==0}

const liveClock={kkt:null,control:null,receivedAt:0,connected:false,drift:null};
const moscowFormatter=new Intl.DateTimeFormat('ru-RU',{timeZone:'Europe/Moscow',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false});
function formatMoscow(ms){return moscowFormatter.format(new Date(ms)).replace(',', '')}
function setText(selector,text){const el=document.querySelector(selector);if(el)el.textContent=text}
function driftText(value){
  if(value===null||value===undefined||Number.isNaN(Number(value)))return 'Расхождение пока не определено';
  const seconds=Math.abs(Math.round(Number(value)));
  if(seconds<=1)return 'Время ККТ синхронизировано с сервером контроля';
  return Number(value)>0?`ККТ отстаёт от сервера контроля на ${seconds} с`:`ККТ спешит относительно сервера контроля на ${seconds} с`;
}
function renderClocks(){
  if(!liveClock.receivedAt)return;
  const elapsed=performance.now()-liveClock.receivedAt;
  if(liveClock.kkt!==null)setText('[data-kkt-clock]',formatMoscow(liveClock.kkt+elapsed));
  if(liveClock.control!==null)setText('[data-control-clock]',formatMoscow(liveClock.control+elapsed));
  setText('[data-clock-age]',`Последний фактический ответ ККТ: ${Math.floor(elapsed/1000)} с назад`);
}
async function updateStatus(){
  try{
    const r=await fetch('/api/status',{cache:'no-store'});if(!r.ok)return;
    const s=await r.json();
    liveClock.kkt=s.kkt_epoch_ms??null;liveClock.control=s.control_epoch_ms??null;liveClock.receivedAt=performance.now();liveClock.connected=!!s.connected;liveClock.drift=s.drift;
    const status=document.querySelector('[data-live-connection]');
    if(status){status.textContent=s.connected?'На связи':'Нет связи';status.closest('.status-line')?.querySelector('.dot')?.classList.toggle('ok',s.connected);status.closest('.status-line')?.querySelector('.dot')?.classList.toggle('bad',!s.connected)}
    setText('[data-last-check]',s.checked_at?`Опрос: ${s.checked_at.replace('T',' ')}`:'Ещё не проверялось');
    const drift=document.querySelector('[data-live-drift]');
    if(drift){drift.textContent=driftText(s.drift);drift.className='clock-drift '+(Math.abs(Number(s.drift||0))>=60?'danger':Math.abs(Number(s.drift||0))>=10?'warning':'ok')}
    renderClocks();
  }catch(e){setText('[data-clock-age]','Не удалось обновить данные ККТ')}
}

document.addEventListener('DOMContentLoaded',()=>{if(document.querySelector('[data-clock-panel]')){updateStatus();setInterval(updateStatus,5000);setInterval(renderClocks,250)}});
