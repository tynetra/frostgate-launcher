const el=id=>document.getElementById(id)
const buttons=[...document.querySelectorAll('button')]
let state={},busy=false,next
const size=n=>{let i=0;while(n>=1024&&i<3){n/=1024;i++}return n.toLocaleString('ru',{maximumFractionDigits:2})+' '+['Б','КБ','МБ','ГБ'][i]}
function render(error){
 const {folder,online,ready,playing,pending,version,plan}=state
 next=!folder?'choose':plan?.count?'apply':ready?'play':online?'check':'choose'
 el('mode').textContent=online?'Канал stable':'Локальный режим'
 el('folder').textContent=folder||'Выбрать папку клиента'
 el('choose').title=folder||'Выберите папку клиента'
 el('headline').textContent=error?'Не удалось завершить действие':playing?'Игра запущена':!folder?'Укажите папку игры':plan?.count?'Доступна установка '+plan.version:pending?'Установка прервана':ready?'Всё готово к игре':'Клиент не найден'
 el('detail').textContent=error||(playing?'Закройте игру перед обновлением.':!folder?(online?'Можно выбрать пустую папку для установки.':'Выберите папку, в которой находится Wow.exe.'):plan?.count?'Изменений файлов — '+plan.count+' · Загрузка ≈ '+size(plan.bytes)+'\n'+plan.notes:pending?'Повторите проверку файлов.':ready?(plan?'Файлы проверены · ':'')+(version?'Версия '+version:'Клиент 3.3.5a')+(online?'':' · Обновления не настроены'):online?'Проверьте файлы для установки.':'Выберите другую папку с Wow.exe.')
 el('primary').textContent=playing?'Запущено':({choose:'Выбрать папку',play:'Играть',check:'Проверить',apply:ready?'Обновить':'Установить'})[next]
 el('check').hidden=!online||!folder||next==='check'
 el('build').hidden=!el('check').hidden
 buttons.forEach(b=>b.disabled=!!playing)
}
async function run(action){
 if(busy)return
 busy=true
 if(action!=='status'){
 document.body.classList.add('busy')
 buttons.forEach(b=>b.disabled=true)
 el('headline').textContent=({play:'Запуск игры…',choose:'Выбор папки…',check:'Проверка файлов…',apply:'Установка…'})[action]
 el('detail').textContent=action==='apply'?'Не закрывайте лаунчер до завершения установки.':''
 }
 const invoke=window.__TAURI__.core.invoke
 const progress=new window.__TAURI__.core.Channel()
 progress.onmessage=([i,n])=>{if(busy)el('headline').textContent=(action==='check'?'Проверка':'Установка')+' · '+i+' из '+n}
 try{state=await invoke('perform',{action,progress});render()
 if(state.smoke && el('primary').textContent==='Выбрать папку' && document.querySelector('main').offsetHeight>0)await invoke('rendered')
 }
 catch(e){try{state=await invoke('perform',{action:'status',progress})}catch{}render(String(e))}
 finally{busy=false;document.body.classList.remove('busy')}
}
el('primary').onclick=()=>run(next)
for(const id of ['choose','check'])el(id).onclick=()=>run(id)
setInterval(()=>{if(state.playing)run('status')},2500)
run('status')
