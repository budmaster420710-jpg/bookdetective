const DB_NAME='bookdetective',STORE='books',$=s=>document.querySelector(s);let books=[],scannerStream,detectorTimer;
function openDB(){return new Promise((ok,no)=>{const r=indexedDB.open(DB_NAME,1);r.onupgradeneeded=()=>r.result.createObjectStore(STORE,{keyPath:'id'});r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error);});}async function loadBooks(){const d=await openDB();return new Promise((ok,no)=>{const r=d.transaction(STORE).objectStore(STORE).getAll();r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error);});}async function saveBook(b){const d=await openDB();return new Promise((ok,no)=>{const r=d.transaction(STORE,'readwrite').objectStore(STORE).put(b);r.onsuccess=ok;r.onerror=()=>no(r.error);});}async function removeAll(){const d=await openDB();return new Promise((ok,no)=>{const r=d.transaction(STORE,'readwrite').objectStore(STORE).clear();r.onsuccess=ok;r.onerror=()=>no(r.error);});}
const clean=v=>(v||'').toLowerCase().replace(/[^a-z0-9]+/g,' ').trim(),idFor=(a,t)=>a?`asin:${a.toUpperCase()}`:`title:${clean(t)}`,escapeHTML=v=>String(v||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function parseFolder(p){const m=p.match(/(?:^|\/)([^/]+?)_([A-Z0-9]{10})(?:\.sdr)(?:\/|$)/i);return m?{title:m[1].replace(/_/g,' ').trim(),asin:m[2].toUpperCase()}:null;}function label(s){return({'want-to-read':'Want to read',reading:'Reading',finished:'Finished','on-device':'On device','not-seen':'Not seen'})[s]||'On device';}function evidence(b){if(b.source==='Kindle USB sidecar')return b.lastDeviceMissedAt?'Previously found on Kindle; not seen in the latest USB scan.':'Kindle USB sidecar found locally.';if(b.source==='Barcode ISBN')return `Physical copy scanned: ISBN ${b.isbn}.`;if(b.sourceLink)return'Saved from a pasted title or link; the link stays in this browser.';return'Added manually in this browser.';}
async function restoreBooks(records){
 const db=await openDB();
 try{
  await new Promise((resolve,reject)=>{
   const tx=db.transaction(STORE,'readwrite'),store=tx.objectStore(STORE);
   tx.oncomplete=resolve;
   tx.onabort=()=>reject(tx.error||Error('restore aborted'));
   try{for(const record of records)store.put(record);}
   catch(error){tx.abort();reject(error);}
  });
 }finally{db.close();}
}
const SHELVES=new Set(['want-to-read','reading','finished','on-device','not-seen']);
const safeShelf=value=>SHELVES.has(value)?value:'on-device';
const safeRating=value=>Number.isInteger(value)&&value>=1&&value<=5?value:0;
function validatedBackup(d){
 if(!d||d.format!=='bookdetective-library-v1'||!Array.isArray(d.books)||d.books.length>10000)throw Error('invalid backup');
 const fields=['id','title','author','asin','isbn','notes','review','source','sourceLink','createdAt','updatedAt','downloadedAt','lastSeenOnDevice','lastDeviceMissedAt'];
 const ids=new Set();
 return d.books.map(b=>{
  if(!b||typeof b!=='object'||Array.isArray(b)||typeof b.id!=='string'||!b.id||typeof b.title!=='string'||!b.title)throw Error('invalid record');
  if(b.id.length>32768||!b.id.trim()||!b.title.trim()||ids.has(b.id))throw Error('invalid or repeated ID');
  ids.add(b.id);
  const out={};
  for(const k of fields){
   if(b[k]===null||b[k]===undefined)continue;
   if(typeof b[k]!=='string'||b[k].length>32768)throw Error('invalid field');
   out[k]=b[k];
  }
  out.status=safeShelf(b.status);out.rating=safeRating(b.rating);out.needsReview=b.needsReview===true;
  return out;
 });
}
function render(){
 const f=$('#filter').value,q=clean($('#search').value),sort=$('#sort').value;
 const string=v=>typeof v==='string'?v:'';
 const visible=books.filter(b=>b&&typeof b==='object'&&(f==='all'||safeShelf(b.status)===f)&&(!q||clean(`${string(b.title)} ${string(b.author)} ${string(b.notes)} ${string(b.review)}`).includes(q)))
 .sort((a,b)=>sort==='title'?string(a.title).localeCompare(string(b.title)):sort==='author'?string(a.author).localeCompare(string(b.author)):sort==='rating'?(safeRating(b.rating)-safeRating(a.rating)||string(a.title).localeCompare(string(b.title))):sort==='status'?label(safeShelf(a.status)).localeCompare(label(safeShelf(b.status))):string(b.updatedAt||b.createdAt).localeCompare(string(a.updatedAt||a.createdAt)));
 $('#total-count').textContent=books.length;$('#reading-count').textContent=books.filter(b=>b?.status==='reading').length;$('#finished-count').textContent=books.filter(b=>b?.status==='finished').length;$('#want-count').textContent=books.filter(b=>b?.status==='want-to-read').length;$('#empty-state').hidden=books.length>0;
 const make=(tag,cls,txt)=>{const el=document.createElement(tag);if(cls)el.className=cls;if(txt!==undefined)el.textContent=txt;return el;};
 const fragment=document.createDocumentFragment();
 for(const b of visible){
  const shelf=safeShelf(b.status),rating=safeRating(b.rating),article=make('article','book'),head=make('div','book-top');
  head.append(make('span','badge '+shelf,label(shelf)));
  if(rating)head.append(make('span','rating','★'.repeat(rating)+'☆'.repeat(5-rating)));
  article.append(head,make('h3','',string(b.title)),make('p','',string(b.author)||'Author not available yet.'));
  if(b.review)article.append(make('p','review-preview','“'+string(b.review)+'”'));
  article.append(make('p','evidence',evidence(b)));
  const button=make('button','','Open book →');button.type='button';button.dataset.edit=string(b.id);article.append(button);
  fragment.append(article);
 }
 $('#book-list').replaceChildren(fragment);
}
function openEditor(b={}){$('#dialog-title').textContent=b.id?'Your book memory':'Add a book';$('#book-id').value=b.id||'';$('#book-title').value=b.title||'';$('#book-author').value=b.author||'';$('#book-status').value=b.status||'want-to-read';$('#book-asin').value=b.asin||'';$('#book-rating').value=b.rating||'';$('#book-review').value=b.review||'';$('#book-notes').value=b.notes||'';$('#book-dialog').showModal();}
async function importKindle(files){const candidates=[...files].filter(f=>/\/(?:AssetDownloadMetadata\.meta|[A-Z0-9]{10}\.mf)$/i.test(f.webkitRelativePath)),found=new Map();for(const file of candidates){const parsed=parseFolder(file.webkitRelativePath);if(!parsed)continue;let downloadedAt=null;if(/AssetDownloadMetadata\.meta$/i.test(file.name))try{const d=JSON.parse(await file.text()),v=Object.values(d).flatMap(x=>Object.values(x||{}));downloadedAt=v.find(x=>typeof x==='string'&&/\d{4}/.test(x))||null;}catch{}found.set(idFor(parsed.asin,parsed.title),{...parsed,downloadedAt});}const seen=new Set(found.keys()),now=new Date().toISOString();let added=0,updated=0;for(const[k,item]of found){const old=books.find(b=>b.id===k||(item.asin&&b.asin===item.asin)||(!b.asin&&clean(b.title)===clean(item.title))),book=old||{id:k,title:item.title,author:'',status:'on-device',notes:'',review:'',rating:0,createdAt:now};old?updated++:added++;await saveBook({...book,asin:item.asin||book.asin||'',source:'Kindle USB sidecar',downloadedAt:item.downloadedAt||book.downloadedAt||null,lastSeenOnDevice:now,needsReview:!book.author,updatedAt:now});}for(const b of books.filter(b=>b.source==='Kindle USB sidecar'&&!seen.has(b.id)))await saveBook({...b,status:b.status==='finished'?'finished':'not-seen',lastDeviceMissedAt:now,updatedAt:now});books=await loadBooks();render();$('#import-result').textContent=found.size?`Imported ${added} new and refreshed ${updated} existing titles. Missing titles are marked “not seen,” never deleted.`:'No supported Kindle sidecars found. Choose the Kindle top-level folder.';}
async function quickAdd(value,{source='Quick add',isbn=''}={}){const text=value.trim(),url=/^https?:\/\//i.test(text)?text:'';if(!text&&!isbn)return;const asin=(url.match(/(?:dp|gp\/product)\/([A-Z0-9]{10})/i)||[])[1]?.toUpperCase()||'',parts=text.split(/\s+(?:—|–|-)\s+/),title=isbn?`ISBN ${isbn}`:(url?'Saved book link':parts.shift().trim()),author=!url&&!isbn?parts.join(' — ').trim():'',old=books.find(b=>(asin&&b.asin===asin)||(isbn&&b.isbn===isbn)||(!url&&!isbn&&clean(b.title)===clean(title)));if(old){openEditor(old);return;}const now=new Date().toISOString();await saveBook({id:idFor(asin,title),title,author,asin,isbn,source,sourceLink:url,status:'want-to-read',notes:'',review:'',rating:0,needsReview:!author,createdAt:now,updatedAt:now});books=await loadBooks();render();$('#quick-add-result').textContent='Saved locally. Open the card anytime to add the author, shelf, review, or rating.';}
function stopScanner(){clearInterval(detectorTimer);detectorTimer=null;if(scannerStream)scannerStream.getTracks().forEach(t=>t.stop());scannerStream=null;$('#barcode-video').srcObject=null;}async function useISBN(value){const isbn=value.replace(/[^0-9X]/gi,'').toUpperCase();if(isbn.length<10||isbn.length>13){$('#scanner-status').textContent='Enter a 10- or 13-digit ISBN.';return;}stopScanner();$('#scanner-dialog').close();await quickAdd('',{source:'Barcode ISBN',isbn});}async function startScanner(){if(!navigator.mediaDevices?.getUserMedia){$('#scanner-status').textContent='This browser cannot use a camera. Enter the ISBN below.';return;}try{scannerStream=await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:'environment'}}});const video=$('#barcode-video');video.srcObject=scannerStream;await video.play();if(!('BarcodeDetector'in window)){$('#scanner-status').textContent='Camera opened, but barcode reading is unavailable. Type the ISBN below.';return;}const detector=new BarcodeDetector({formats:['ean_13','ean_8','isbn_10','isbn_13','upc_a']});$('#scanner-status').textContent='Point the camera at the ISBN barcode.';detectorTimer=setInterval(async()=>{try{const c=await detector.detect(video);if(c[0]?.rawValue)useISBN(c[0].rawValue);}catch{}},650);}catch{$('#scanner-status').textContent='Camera permission was not granted. Enter the ISBN manually.';}}
$('#kindle-folder').addEventListener('change',e=>importKindle(e.target.files));$('#manual-add').onclick=()=>openEditor();$('#scan-barcode').onclick=()=>{$('#scanner-dialog').showModal();startScanner();};$('#scanner-dialog').addEventListener('close',stopScanner);$('#isbn-form').addEventListener('submit',e=>{e.preventDefault();useISBN($('#isbn-value').value);});$('#quick-add-form').addEventListener('submit',async e=>{e.preventDefault();await quickAdd($('#quick-add-value').value);$('#quick-add-value').value='';});['search','filter','sort'].forEach(id=>$('#'+id).addEventListener(id==='search'?'input':'change',render));$('#book-list').addEventListener('click',e=>{if(e.target.dataset.edit)openEditor(books.find(b=>b.id===e.target.dataset.edit));});$('#book-form').addEventListener('submit',async e=>{if(e.submitter?.value==='cancel')return;e.preventDefault();const old=books.find(b=>b.id===$('#book-id').value)||{},asin=$('#book-asin').value.trim().toUpperCase(),title=$('#book-title').value.trim(),now=new Date().toISOString();await saveBook({...old,id:old.id||idFor(asin,title),title,author:$('#book-author').value.trim(),status:$('#book-status').value,asin,notes:$('#book-notes').value.trim(),review:$('#book-review').value.trim(),rating:Number($('#book-rating').value)||0,needsReview:!$('#book-author').value.trim(),source:old.source||'Manual entry',createdAt:old.createdAt||now,updatedAt:now});books=await loadBooks();$('#book-dialog').close();render();});$('#export-library').onclick=()=>{const blob=new Blob([JSON.stringify({format:'bookdetective-library-v1',exportedAt:new Date().toISOString(),books},null,2)],{type:'application/json'}),a=Object.assign(document.createElement('a'),{href:URL.createObjectURL(blob),download:`bookdetective-library-${new Date().toISOString().slice(0,10)}.json`});a.click();URL.revokeObjectURL(a.href);};$('#restore-library').addEventListener('change',async e=>{try{const file=e.target.files[0];if(!file||file.size>16*1024*1024)throw Error('invalid backup size');const records=validatedBackup(JSON.parse(await file.text()));await restoreBooks(records);books=await loadBooks();render();$('#import-result').textContent='Library export restored locally.';}catch{$('#import-result').textContent='That file is not a BookDetective library export.';}});$('#clear-library').onclick=async()=>{if(confirm('Clear every local BookDetective record? This never changes Kindle files.')){await removeAll();books=[];render();}};if('serviceWorker'in navigator)navigator.serviceWorker.register('./sw.js');books=await loadBooks();render();
