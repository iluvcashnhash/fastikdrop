(function () {
  'use strict';
  const $=id=>document.getElementById(id);
  const fragment=new URLSearchParams(location.hash.slice(1));
  let token=fragment.get('admin')||'';
  if(location.hash)history.replaceState(null,'',location.pathname+location.search);
  try{if(token)sessionStorage.setItem('fastikdrop.admin',token);else token=sessionStorage.getItem('fastikdrop.admin')||'';}catch{}
  let current=null,selected='',stopped=false,polling=false,failures=0;
  let busy=false;
  function notice(message,kind='info'){$('admin-notice').textContent=message;$('admin-notice').className='notice '+kind;$('admin-notice').hidden=!message;}
  function bytes(value){const units=['Б','КБ','МБ','ГБ'];let n=Number(value)||0,i=0;while(n>=1024&&i<3){n/=1024;i++;}return new Intl.NumberFormat('ru-RU',{maximumFractionDigits:i?1:0}).format(n)+' '+units[i];}
  async function api(url,data){
    const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),url.endsWith('choose-folder')?300000:15000);
    try{
      const response=await fetch(url,{method:data===undefined?'GET':'POST',headers:{Authorization:'Bearer '+token,...(data!==undefined?{'Content-Type':'application/json'}:{})},body:data===undefined?undefined:JSON.stringify(data),credentials:'omit',cache:'no-store',redirect:'error',signal:controller.signal});
      const value=await response.json();
      if(!response.ok){const error=new Error(value.error||'Не удалось выполнить запрос.');error.status=response.status;throw error;}
      return value;
    }finally{clearTimeout(timer);}
  }
  function secureLink(value,protocols){try{const url=new URL(value);return protocols.includes(url.protocol)?url.href:'';}catch{return '';}}
  function drawPair(){
    if(!current)return;
    const urls=current.phoneURLs||[];
    const address=urls.find(x=>x.url===selected)||urls[0];
    selected=address?address.url:'';
    const select=$('network-select');
    const options=urls.map(x=>x.url).join('|');
    if(select.dataset.options!==options){
      select.replaceChildren();
      for(const item of urls){const option=document.createElement('option');option.value=item.url;let host='';try{host=new URL(item.url).host;}catch{}option.textContent=item.label+(host&&!item.label.includes(host)?' · '+host:'');select.append(option);}
      if(!urls.length){const option=document.createElement('option');option.textContent='Нужен новый QR-код';option.value='';select.append(option);}
      select.dataset.options=options;
    }
    select.value=selected;select.disabled=urls.length<2;
    const qr=$('pair-qr'),placeholder=$('qr-placeholder');
    const validQR=address&&/^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(address.qr||'');
    qr.hidden=!validQR;placeholder.hidden=!!validQR;
    if(validQR&&qr.getAttribute('src')!==address.qr)qr.setAttribute('src',address.qr);
    if(!validQR){qr.removeAttribute('src');placeholder.querySelector('span').textContent=current.phoneConnected?'✓':'⌁';placeholder.querySelector('p').textContent=current.phoneConnected?'iPhone подключён':'Создайте новый QR-код';}
    $('copy-link').disabled=!address;
    const help=address&&secureLink(address.helpURL,['http:','https:']);
    const link=$('trust-help');link.hidden=!help;if(help)link.href=help;else link.removeAttribute('href');
    updateExpiry();
  }
  function updateExpiry(){
    if(!current)return;
    const remaining=Math.ceil((Date.parse(current.pairExpiresAt)-Date.now())/1000);
    $('pair-status').textContent=!(current.phoneURLs||[]).length
      ?(current.phoneConnected?'Подключено. Для другого устройства обновите QR-код.':'Нажмите ↻, чтобы создать код подключения.')
      :remaining>0?'Одноразовый код · ещё '+Math.floor(remaining/60)+':'+String(remaining%60).padStart(2,'0'):'Код истёк. Нажмите ↻, чтобы обновить.';
  }
  const rows=new Map();
  function drawTransfers(transfers){
    $('desktop-empty').hidden=transfers.length>0;
    $('transfer-count').textContent=String(transfers.length);
    const visible=[...transfers].sort((a,b)=>Date.parse(b.updatedAt)-Date.parse(a.updatedAt)).slice(0,100);
    const ids=new Set(visible.map(x=>x.id));
    for(const [id,row]of rows)if(!ids.has(id)){row.remove();rows.delete(id);}
    const labels={uploading:'Принимаем файл',receiving:'Принимаем файл',verifying:'Проверяем контрольную сумму',complete:'Сохранено · SHA-256 совпадает',completed:'Сохранено · SHA-256 совпадает',error:'Передача не завершена'};
    for(const transfer of visible){
      let row=rows.get(transfer.id);
      if(!row){row=$('desktop-transfer-template').content.firstElementChild.cloneNode(true);rows.set(transfer.id,row);}
      row.dataset.state=transfer.status;
      row.querySelector('.file-name').textContent=transfer.savedName||transfer.name;
      row.querySelector('.file-name').title=transfer.savedName||transfer.name;
      row.querySelector('.file-status').textContent=transfer.error||labels[transfer.status]||'Ожидает продолжения';
      const complete=transfer.status==='complete'||transfer.status==='completed';
      const percent=complete?100:transfer.size?Math.min(100,transfer.offset/transfer.size*100):0;
      row.querySelector('.file-percent').textContent=complete?'✓':Math.floor(percent)+'%';
      row.querySelector('progress').value=percent;
      row.querySelector('progress').hidden=complete;
      row.querySelector('.file-size').textContent=complete?bytes(transfer.size):bytes(transfer.offset)+' / '+bytes(transfer.size);
      const date=new Date(transfer.updatedAt);
      row.querySelector('.file-time').textContent=Number.isNaN(date.getTime())?'':date.toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'});
      $('transfer-list').append(row);
    }
  }
  function render(state){
    current=state;
    $('version').textContent='v'+state.version;
    $('save-dir').textContent=state.saveDir;
    if(document.activeElement!==$('folder-input'))$('folder-input').value=state.saveDir;
    $('certificate-fingerprint').textContent=state.certificateFingerprint||'';
    $('phone-state').querySelector('.status-dot').className=state.phoneConnected?'status-dot':'status-dot idle';
    $('phone-state').lastElementChild.textContent=state.phoneConnected?'iPhone подключён':'Ждём iPhone';
    const pending=state.hasPending??(state.transfers||[]).some(x=>x.status!=='complete'&&x.status!=='completed');
    $('choose-folder').disabled=pending||busy;
    $('clear-partials').disabled=!pending||busy||stopped;
    $('folder-form').querySelector('button').disabled=pending||busy;
    $('choose-folder').title=pending?'Завершите или отмените незавершённые передачи':'';
    drawPair();drawTransfers(state.transfers||[]);
  }
  async function action(path,data={}){
    if(busy||stopped)return;
    busy=true;if(current)render(current);
    try{const result=await api('/api/admin/'+path,data);if(result.phoneURLs)render(result);notice('');return result;}
    catch(error){notice(error.message,'error');}
    finally{busy=false;if(current)render(current);}
  }
  async function poll(){
    if(stopped||polling||busy)return;
    if(!token){notice('Откройте панель по ссылке из окна консоли FastikDrop. В этой вкладке нет ключа управления.','error');$('receiver-status').textContent='Нужна ссылка из консоли';return;}
    polling=true;
    try{
      const state=await api('/api/admin/state');render(state);
      if(failures)notice('Соединение с FastikDrop восстановлено.');failures=0;
      $('receiver-status').replaceChildren();const dot=document.createElement('span');dot.className='status-dot';$('receiver-status').append(dot,document.createTextNode('Приём включён'));
    }catch(error){
      failures++;
      $('receiver-status').textContent='Нет связи';
      notice(error.status===401||error.status===403?'Ключ управления больше не действует. Откройте новую ссылку из окна FastikDrop.':'Нет связи с FastikDrop. Проверьте, что окно программы открыто. Пробуем подключиться снова.','error');
    }finally{polling=false;}
  }
  $('download-profile').addEventListener('click',async()=>{
    try {
      const response=await fetch('/api/admin/profile',{headers:{Authorization:'Bearer '+token},credentials:'omit',cache:'no-store',redirect:'error'});
      if(!response.ok)throw new Error('Не удалось скачать публичный профиль.');
      const blob=await response.blob(),url=URL.createObjectURL(blob),link=document.createElement('a');
      link.href=url;link.download='FastikDrop.mobileconfig';document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),30000);
      notice('Скачан только публичный сертификат. Передайте профиль на iPhone через доверенный канал; закрытый ключ остаётся на ноутбуке.');
    }catch(error){notice(error.message,'error');}
  });
  $('network-select').addEventListener('change',event=>{selected=event.target.value;drawPair();});
  $('renew-pair').addEventListener('click',()=>action('new-pair'));
  $('open-folder').addEventListener('click',()=>action('open-folder'));
  $('choose-folder').addEventListener('click',()=>action('choose-folder'));
  $('folder-form').addEventListener('submit',event=>{event.preventDefault();const saveDir=$('folder-input').value.trim();if(saveDir)action('settings',{saveDir});});
  $('clear-partials').addEventListener('click',()=>{
    if(!busy&&!stopped&&current&&(current.hasPending??(current.transfers||[]).some(x=>x.status!=='complete'&&x.status!=='completed')))$('clear-partials-dialog').showModal();
  });
  $('cancel-clear-partials').addEventListener('click',()=>$('clear-partials-dialog').close());
  $('confirm-clear-partials').addEventListener('click',async()=>{
    $('clear-partials-dialog').close();
    const result=await action('clear-partials');
    if(result)notice('Незавершённые передачи удалены. Уже сохранённые файлы остались на месте.');
  });
  $('copy-link').addEventListener('click',async()=>{
    if(!selected)return;
    try{
      if(navigator.clipboard&&navigator.clipboard.writeText)await navigator.clipboard.writeText(selected);
      else{
        const input=document.createElement('textarea');input.value=selected;input.className='clipboard-input';document.body.append(input);input.select();const copied=document.execCommand('copy');input.remove();if(!copied)throw new Error('Не удалось скопировать ссылку.');
      }
      $('copy-link').textContent='Ссылка скопирована ✓';setTimeout(()=>$('copy-link').textContent='Скопировать ссылку',2500);
    }catch{notice('Браузер не разрешил копирование. Отсканируйте QR-код камерой iPhone.','error');}
  });
  $('stop-receiver').addEventListener('click',()=>$('stop-dialog').showModal());
  $('stop-dialog').addEventListener('close',async()=>{
    if($('stop-dialog').returnValue!=='stop')return;
    const result=await action('stop');
    if(result&&result.ok){
      stopped=true;
      $('receiver-status').textContent='Приём остановлен';
      notice('FastikDrop остановлен. Чтобы снова принимать файлы, запустите программу.');
      for(const id of ['copy-link','renew-pair','choose-folder','open-folder','clear-partials','stop-receiver'])$(id).disabled=true;
      $('pair-qr').hidden=true;$('qr-placeholder').hidden=false;
      $('qr-placeholder').querySelector('span').textContent='⌁';$('qr-placeholder').querySelector('p').textContent='До следующей передачи';
      $('pair-status').textContent='Новое подключение появится после запуска.';
    }
  });
  poll();setInterval(poll,2000);setInterval(()=>{if(!stopped)updateExpiry();},1000);
})();
