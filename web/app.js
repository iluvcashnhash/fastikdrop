(function (root) {
  'use strict';
  const SHA256 = typeof module === 'object' && module.exports ? require('./sha256.js') : root.FastikSHA256;
  const MAX_CHUNK = 4 * 1024 * 1024;
  const isComplete = value => value.status === 'complete' || value.status === 'completed';
  const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
  function interrupted(signal) {
    if (signal && signal.aborted) throw new DOMException('Передача приостановлена', 'AbortError');
  }
  function retriable(error) {
    return !error.status || error.status === 408 || error.status === 429 || error.status >= 500;
  }
  function validOffset(offset, size) {
    if (!Number.isSafeInteger(offset) || offset < 0 || offset > size) throw new Error('Ноутбук вернул неверную позицию файла.');
    return offset;
  }
  async function transferFile(file, api, options) {
    const {resumeKey, fingerprint, signal} = options;
    const update = options.onProgress || (() => {});
    const sleep = options.wait || wait;
    const request = async (url, config = {}) => {
      interrupted(signal);
      return api(url, {...config, signal, resumeKey});
    };
    async function retry(url, config) {
      for (let attempt = 0; ; attempt++) {
        try { return await request(url, config); }
        catch (error) {
          interrupted(signal);
          if (!retriable(error) || attempt >= 4) throw error;
          update({stage:'reconnecting', attempt:attempt+1});
          await sleep(Math.min(500 * 2 ** attempt, 4000));
        }
      }
    }
    const upload = await retry('/api/uploads', {method:'POST', json:{
      name:file.name, size:file.size, lastModified:file.lastModified || 0,
      mime:file.type || 'application/octet-stream', fingerprint, resumeKey
    }});
    const id = upload.id;
    if (!id || !/^[a-zA-Z0-9_-]+$/.test(id)) throw new Error('Ноутбук вернул неверный номер передачи.');
    const base = '/api/uploads/' + encodeURIComponent(id);
    let offset = validOffset(upload.offset, file.size);
    const chunkSize = Math.min(MAX_CHUNK, Number(upload.chunkSize) || MAX_CHUNK);
    if (!Number.isSafeInteger(chunkSize) || chunkSize <= 0) throw new Error('Неверный размер блока.');
    let hash = new SHA256();
    let hashed = 0;
    update({id, offset, stage:'hashing', hashed:0});
    async function hashTo(target) {
      if (hashed > target) { hash = new SHA256(); hashed = 0; }
      while (hashed < target) {
        interrupted(signal);
        const end = Math.min(hashed + MAX_CHUNK, target);
        const bytes = new Uint8Array(await file.slice(hashed, end).arrayBuffer());
        interrupted(signal);
        hash.update(bytes); hashed=end;
        update({id, offset, stage:'hashing', hashed});
        await sleep(0);
      }
    }
    await hashTo(offset);
    while (offset < file.size) {
      interrupted(signal);
      const start = offset;
      let bytes = new Uint8Array(await file.slice(start, Math.min(start+chunkSize, file.size)).arrayBuffer());
      const expected = start + bytes.byteLength;
      const chunkHash = new SHA256().update(bytes).hex();
      let next = start;
      for (let attempt = 0; ; attempt++) {
        try {
          update({id, offset, stage:'sending'});
          const response = await request(base + '/chunk?offset=' + start, {
            method:'PUT', body:bytes, headers:{'Content-Type':'application/octet-stream','X-Chunk-SHA256':chunkHash}
          });
          next = validOffset(response.offset, file.size);
          if (next !== expected) throw new Error('Ноутбук не подтвердил полный блок файла.');
          break;
        } catch (error) {
          interrupted(signal);
          if ((!retriable(error) && error.status !== 409) || attempt >= 4) throw error;
          update({id,offset,stage:'reconnecting',attempt:attempt+1});
          await sleep(Math.min(500 * 2 ** attempt,4000));
          const remote = await retry(base);
          next = validOffset(remote.offset,file.size);
          if (next !== start) break;
        }
      }
      offset = next;
      if (offset === expected && hashed === start) { hash.update(bytes); hashed=offset; }
      else { bytes=null; await hashTo(offset); }
      update({id, offset, stage:'sending'});
    }
    interrupted(signal);
    const expectedHash = hash.hex();
    update({id,offset,stage:'verifying'});
    let result;
    if (isComplete(upload)) result = upload;
    else {
      let verifying=false, polls=0, failures=0;
      for (;;) {
        if(verifying){
          if(++polls>450)throw new Error('Проверка большого файла ещё не завершена. Нажмите «Повторить», чтобы узнать результат.');
          update({id,offset,stage:'verifying'});
          await sleep(2000);
          const remote=await retry(base);
          if(isComplete(remote)){result=remote;break;}
          if(remote.status==='verifying')continue;
          verifying=false;
        }
        try { result = await request(base+'/finish', {method:'POST',json:{sha256:expectedHash}}); break; }
        catch (error) {
          interrupted(signal);
          if(error.status===409&&error.code==='verifying'){verifying=true;continue;}
          if (!retriable(error) || failures >= 4) throw error;
          failures++;
          update({id,offset,stage:'reconnecting',attempt:failures});
          await sleep(Math.min(500 * 2 ** (failures-1),4000));
          const remote = await retry(base);
          if (isComplete(remote)) { result=remote; break; }
          if(remote.status==='verifying')verifying=true;
        }
      }
    }
    if (!isComplete(result) || result.sha256 !== expectedHash) throw new Error('Контрольная сумма не совпала. Успешное сохранение не подтверждено.');
    update({id,offset:file.size,stage:'complete',savedName:result.savedName});
    return result;
  }
  async function fingerprintFile(file) {
    const hash = new SHA256();
    hash.update(new TextEncoder().encode(JSON.stringify([file.name,file.size,file.lastModified||0,file.type||''])));
    hash.update(new Uint8Array(await file.slice(0,65536).arrayBuffer()));
    if (file.size > 65536) hash.update(new Uint8Array(await file.slice(file.size-65536).arrayBuffer()));
    return hash.hex();
  }
  function randomKey() {
    if (!root.crypto || !root.crypto.getRandomValues) throw new Error('В Safari недоступен безопасный генератор ключей. Откройте HTTPS-адрес из QR-кода.');
    return Array.from(root.crypto.getRandomValues(new Uint8Array(32)), b=>b.toString(16).padStart(2,'0')).join('');
  }
  function formatBytes(value) {
    if (!Number.isFinite(value) || value < 0) return '0 Б';
    const units=['Б','КБ','МБ','ГБ'];
    let unit=0; while(value>=1024 && unit<3){value/=1024;unit++;}
    return new Intl.NumberFormat('ru-RU',{maximumFractionDigits:unit ? 1 : 0}).format(value)+' '+units[unit];
  }
  if (typeof module === 'object' && module.exports) {
    module.exports={transferFile,fingerprintFile,formatBytes}; return;
  }
  const $ = id => document.getElementById(id);
  let token='';
  let session=null;
  let running=false;
  let wakeLock=null;
  const queue=[];
  const memoryKeys=new Map();
  const storage={
    get(store,key){try{return root[store].getItem(key)||'';}catch{return '';}},
    set(store,key,value){try{root[store].setItem(key,value);return true;}catch{return false;}},
    remove(store,key){try{root[store].removeItem(key);}catch{}}
  };
  function notice(message, kind='info') {
    $('notice').textContent=message; $('notice').className='notice '+kind; $('notice').hidden=!message;
  }
  async function api(url, options={}) {
    const headers={...options.headers};
    if(token) headers.Authorization='Bearer '+token;
    if(options.resumeKey) headers['X-Resume-Key']=options.resumeKey;
    let body=options.body;
    if(options.json!==undefined){headers['Content-Type']='application/json';body=JSON.stringify(options.json);}
    const controller=new AbortController();
    const abort=()=>controller.abort();
    if(options.signal) options.signal.addEventListener('abort',abort,{once:true});
    if(options.signal && options.signal.aborted) controller.abort();
    const timer=setTimeout(abort,90000);
    try {
      const response=await fetch(url,{method:options.method||'GET',headers,body,signal:controller.signal,credentials:'omit',cache:'no-store',redirect:'error'});
      let data; try {data=await response.json();} catch {throw new Error('Не удалось прочитать ответ ноутбука.');}
      if(!response.ok){const error=new Error(data.error||'Не удалось выполнить запрос.');Object.assign(error,{status:response.status,code:data.code,offset:data.offset});throw error;}
      return data;
    } finally {clearTimeout(timer);if(options.signal) options.signal.removeEventListener('abort',abort);}
  }
  function connected(value) {
    session=value;
    $('connection-dot').className=value?'status-dot':'status-dot idle';
    $('connection-text').textContent=value?'Подключено':'Нет подключения';
    $('target-name').textContent=value?value.deviceName:'Ваш ноутбук';
    $('target-caption').textContent=value?'Готов принять файлы по защищённому соединению':'Отсканируйте QR-код на экране ноутбука';
    $('pick-photos').disabled=!value; $('pick-files').disabled=!value;
    $('pair-panel').hidden=!!value;
    $('reconnect').hidden=!!value;
  }
  function stageLabel(item) {
    const labels={queued:'В очереди',preparing:'Готовим файл',hashing:'Проверяем отправленную часть',sending:'Передаём',reconnecting:'Восстанавливаем соединение',verifying:'Проверяем целостность',complete:'Сохранено и проверено',paused:'На паузе',error:'Не завершено',cancelled:'Отменено',cancelling:'Отменяем'};
    return labels[item.stage]||'В очереди';
  }
  function fileIcon(file) {return file.type.startsWith('video/')?'▷':file.type.startsWith('image/')?'▧':'↗';}
  function updateItem(item) {
    const row=item.row;
    row.dataset.state=item.stage;
    const shownName=item.stage==='complete'&&item.savedName?item.savedName:item.file.name;
    row.querySelector('.file-name').textContent=shownName;
    row.querySelector('.file-name').title=shownName;
    row.querySelector('.file-status').textContent=item.error||stageLabel(item);
    const percent=item.file.size ? Math.min(100,item.offset/item.file.size*100) : item.stage==='complete'?100:0;
    row.querySelector('progress').value=percent;
    row.querySelector('.file-percent').textContent=item.stage==='complete'?'100%':Math.floor(percent)+'%';
    row.querySelector('.file-size').textContent=formatBytes(item.offset)+' / '+formatBytes(item.file.size);
    const action=row.querySelector('.file-action');
    const busy=['preparing','hashing','sending','reconnecting','verifying'].includes(item.stage);
    action.textContent=busy?'Пауза':item.stage==='error'?'Повторить':'Продолжить';
    action.hidden=['complete','cancelled','cancelling','queued'].includes(item.stage);
    const cancel=row.querySelector('.file-cancel');
    cancel.hidden=['complete','cancelled','cancelling'].includes(item.stage);
    row.querySelector('.file-detail').textContent=item.stage==='sending'&&item.speed>0
      ?formatBytes(item.speed)+'/с · '+eta((item.file.size-item.offset)/item.speed)
      :item.stage==='complete'?'SHA-256 совпадает':item.stage==='hashing'?'Читаем файл, чтобы продолжить безопасно':'';
    const total=queue.reduce((n,x)=>n+x.file.size,0);
    const done=queue.filter(x=>x.stage==='complete').length;
    $('queue-summary').textContent=queue.length+' · '+formatBytes(total);
    $('empty-queue').hidden=queue.length>0;
    $('queue-count').textContent=done?done+' из '+queue.length+' сохранено':'Файлы отправляются по очереди';
  }
  function eta(seconds) {
    if(seconds<5)return'почти готово';
    if(seconds<60)return'осталось ~'+Math.ceil(seconds)+' с';
    return'осталось ~'+Math.ceil(seconds/60)+' мин';
  }
  function addRow(item) {
    const row=$('file-template').content.firstElementChild.cloneNode(true);
    item.row=row;
    row.querySelector('.file-name').textContent=item.file.name;
    row.querySelector('.file-glyph').textContent=fileIcon(item.file);
    row.querySelector('.file-action').addEventListener('click',()=>{
      if(['preparing','hashing','sending','reconnecting','verifying'].includes(item.stage)) {
        item.stage='paused';if(item.controller)item.controller.abort();updateItem(item);
      } else {item.stage='queued';item.error='';updateItem(item);pump();}
    });
    row.querySelector('.file-cancel').addEventListener('click',async()=>{
      item.cancelRequested=true;item.stage='cancelling';if(item.controller)item.controller.abort();updateItem(item);
      if(!item.active) await cancelItem(item);
    });
    $('file-list').append(row);updateItem(item);
  }
  async function cancelItem(item) {
    try {
      if(item.stage==='complete'){item.cancelRequested=false;updateItem(item);return;}
      // A create request may have committed before its response was interrupted.
      // Resolve that idempotent request before cancelling so no partial is orphaned.
      if(!item.id&&item.key){
        const remote=await api('/api/uploads',{method:'POST',json:{
          name:item.file.name,size:item.file.size,lastModified:item.file.lastModified||0,
          mime:item.file.type||'application/octet-stream',fingerprint:item.fingerprint,resumeKey:item.key
        }});
        item.id=remote.id;
      }
      if(item.id)await api('/api/uploads/'+encodeURIComponent(item.id),{method:'DELETE',resumeKey:item.key});
      item.stage='cancelled';item.error='';
      if(item.fingerprint){storage.remove('localStorage','fastikdrop.resume.'+item.fingerprint);memoryKeys.delete(item.fingerprint);}
    } catch(error) {item.stage='error';item.error='Не удалось отменить: '+error.message;}
    item.cancelRequested=false;updateItem(item);
  }
  async function wake() {
    if('wakeLock' in navigator && document.visibilityState==='visible'){
      try {wakeLock=await navigator.wakeLock.request('screen');} catch {}
    }
  }
  async function pump() {
    if(running||!session)return;
    running=true;await wake();
    try {
      for(;;){
        const item=queue.find(x=>x.stage==='queued');if(!item||!session)break;
        item.active=true;item.controller=new AbortController();item.stage='preparing';item.error='';updateItem(item);
        try {
          if(!item.fingerprint)item.fingerprint=await fingerprintFile(item.file);
          interrupted(item.controller.signal);
          const stored=storage.get('localStorage','fastikdrop.resume.'+item.fingerprint);
          item.key=item.key||memoryKeys.get(item.fingerprint)||(/^[a-f0-9]{64}$/.test(stored)?stored:randomKey());
          memoryKeys.set(item.fingerprint,item.key);
          if(!storage.set('localStorage','fastikdrop.resume.'+item.fingerprint,item.key))notice('Safari не сохраняет ключ продолжения. Не закрывайте вкладку до завершения файлов.');
          let sampleTime=performance.now(),sampleOffset=item.offset;
          const result=await transferFile(item.file,api,{
            resumeKey:item.key,fingerprint:item.fingerprint,signal:item.controller.signal,
            onProgress(event){
              // A response can settle after pause/cancel. The next attempt
              // reconciles its offset; stale progress must not replace the
              // user's queued resume (or cancellation) while this one unwinds.
              if(item.controller.signal.aborted)return;
              if(event.id)item.id=event.id;
              if(event.offset!==undefined)item.offset=event.offset;
              if(event.stage)item.stage=event.stage;
              if(event.stage==='sending'){
                const now=performance.now(),elapsed=(now-sampleTime)/1000;
                if(elapsed>=0.6){item.speed=Math.max(0,(item.offset-sampleOffset)/elapsed);sampleTime=now;sampleOffset=item.offset;}
              }
              updateItem(item);
            }
          });
          item.stage='complete';item.savedName=result.savedName;item.offset=item.file.size;
          storage.remove('localStorage','fastikdrop.resume.'+item.fingerprint);memoryKeys.delete(item.fingerprint);
          updateItem(item);
        } catch(error) {
          if(item.controller.signal.aborted){
            // Resume may be clicked before the aborted fetch rejects. Keep
            // that queued intent so this pump starts a fresh attempt below.
            if(!item.cancelRequested&&item.stage!=='queued')item.stage='paused';
          }
          else {
            item.stage='error';item.error=error.message;
            if(error.status===401||error.status===403){
              connected(null);token='';storage.remove('sessionStorage','fastikdrop.session');
              notice('Подключение завершилось. На ноутбуке обновите QR-код и откройте его в Safari. Затем выберите те же файлы для продолжения.','error');
            }
          }
          updateItem(item);
        } finally {
          item.active=false;
          if(item.cancelRequested)await cancelItem(item);
        }
      }
    } finally {running=false;if(wakeLock){try{await wakeLock.release();}catch{}wakeLock=null;}}
  }
  async function selectFiles(files) {
    if(!session)return;
    const max=session.maxFileSize||50*1024**3;
    for(const file of files){
      if(file.size>max){notice('Файл «'+file.name+'» больше лимита '+formatBytes(max)+'.','error');continue;}
      if(queue.some(x=>x.file.name===file.name&&x.file.size===file.size&&x.file.lastModified===file.lastModified&&!['complete','cancelled'].includes(x.stage)))continue;
      const item={file,stage:'queued',offset:0,speed:0,error:'',active:false};queue.push(item);addRow(item);
    }
    pump();
  }
  $('pick-photos').addEventListener('click',()=>$('photos-input').click());
  $('pick-files').addEventListener('click',()=>$('files-input').click());
  for(const id of ['photos-input','files-input'])$(id).addEventListener('change',event=>{selectFiles(Array.from(event.target.files||[]));event.target.value='';});
  $('reconnect').addEventListener('click',()=>connect(''));
  $('reconnect-form').addEventListener('submit',event=>{
    event.preventDefault();
    try{
      const raw=$('connection-link').value.trim();
      const url=new URL(raw,location.href);
      if(url.origin!==location.origin)throw new Error('Откройте новую ссылку непосредственно в Safari. Адрес ноутбука изменился.');
      const code=new URLSearchParams(url.hash.slice(1)).get('code');
      if(!code)throw new Error('Вставьте полную ссылку, скопированную на ноутбуке.');
      $('connection-link').value='';connect(code);
    }catch(error){notice(error.message,'error');}
  });
  document.addEventListener('visibilitychange',()=>{
    if(document.visibilityState==='visible'&&running)wake();
  });
  root.addEventListener('online',()=>{if(session)pump();});
  root.addEventListener('beforeunload',event=>{
    if(queue.some(x=>!['complete','cancelled'].includes(x.stage))){event.preventDefault();event.returnValue='';}
  });
  async function connect(code) {
    $('connection-text').textContent='Подключаемся…';
    try{
      let value;
      if(code){
        value=await api('/api/pair',{method:'POST',json:{code,deviceName:/iPhone|iPad/.test(navigator.userAgent)?'iPhone / iPad':'Браузер'}});
        token=value.token;storage.set('sessionStorage','fastikdrop.session',token);
      } else {
        token=storage.get('sessionStorage','fastikdrop.session');
        if(!token){connected(null);return;}
        value=await api('/api/session');
      }
      connected(value);notice('');pump();
    }catch(error){
      connected(null);
      if(error.status===401||error.status===403){token='';storage.remove('sessionStorage','fastikdrop.session');}
      notice(error.status===401||error.status===403?'Этот QR-код уже использован или истёк. Обновите его на ноутбуке и откройте новую ссылку.':error.message,'error');
    }
  }
  const fragment=new URLSearchParams(location.hash.slice(1));
  const code=fragment.get('code')||'';
  if(location.hash)history.replaceState(null,'',location.pathname+location.search);
  connect(code);
})(typeof globalThis !== 'undefined' ? globalThis : window);
