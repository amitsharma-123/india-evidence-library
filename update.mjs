import fs from 'node:fs';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
const statePaths=["AN","AP","AR","AS","BR","CH","CG","ND","DL","GA","GJ","HR","HP","JK","JH","KA","KL","LA","LD","MP","MH","MN","ML","MZ","NL","OD","PY","PB","RJ","SK","TN","TS","TR","UP","UK","WB"];

const daily=[
 ['uid-om','UIDAI','Official Memorandum','https://uidai.gov.in/en/official-memorandums','uidai'],
 ['uid-cir','UIDAI','Circular','https://uidai.gov.in/en/circulars','uidai'],
 ['uid-reg','UIDAI','Gazette','https://uidai.gov.in/en/gazetted-notifications','uidai'],
 ['uid-api','UIDAI','Authentication','https://uidai.gov.in/en/authentication-documents','uidai'],
 ['uid-enrol','UIDAI','Enrolment & Update','https://uidai.gov.in/en/enrolment-documents','uidai'],
 ['pib','PIB','Press release','https://pib.gov.in/RssMain.aspx?ModId=6&Lang=1&Regid=1','rss'],
 ['dp','Delhi Police','Gazette','https://delhipolice.mha.gov.in/Gazette','pdf'],
 ['sc','Supreme Court of India','Courts','https://www.sci.gov.in/','court'],
 ['india','India Code','Law','https://indiacode.gov.in/','law'],
 ['parl','Parliament of India','Parliament','https://elibrary.sansad.in/','parliament'],
 ['igod','NIC','Directory','https://igod.gov.in/organization/new_additions','directory'],
 ['trai','TRAI','Technology','https://www.trai.gov.in/','trai'],
 ['dopt','DoPT','Government notices','https://dopt.gov.in/documents/orders-and-notices','pdf']
];
const day=(t=new Date())=>new Date(+t+19800000).toISOString().slice(0,10);
function feeds(){
 const start=(Math.floor(Date.parse(day())/86400000)*3)%statePaths.length;
 return [...daily,...Array.from({length:3},(_,i)=>{let id=statePaths[(start+i)%statePaths.length];return ['igod-'+id,'NIC','Directory · '+id,'https://igod.gov.in/sg/'+id+'/categories','directory']})]
}
const plain=s=>s.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g,'$1').replace(/<[^>]*>/g,' ').replace(/&(?:amp|#38);/gi,'&').replace(/&(?:nbsp|#160);/gi,' ').replace(/&quot;/gi,'"').replace(/&#(?:039|39);/g,"'").replace(/\s+/g,' ').trim()
const goodHost=(h)=>/^[a-z0-9.-]+\.(?:gov|nic)\.in$/i.test(h)||['sansad.in','elibrary.sansad.in'].includes(h);
function safe(h,src,any=false){
 try{const a=new URL(h.replace(/&amp;/g,'&').trim(),src),b=new URL(src);
 if(!goodHost(a.hostname)||a.username||a.password||a.port||!/^https?:$/.test(a.protocol)||/session|access_token|login|javascript:|redirect=|[?&]token=/i.test(a.href))return '';
 if(!any&&a.hostname.replace(/^www\./,'')!==b.hostname.replace(/^www\./,'')&&!(b.hostname.endsWith('uidai.gov.in')&&a.hostname==='backend.uidai.gov.in')&&!(b.hostname==='www.sci.gov.in'&&a.hostname==='api.sci.gov.in'))return '';
 a.protocol='https:';a.hash='';return a.href
 }catch{return ''}
}
function idFor(s){let h=0x811c9dc5;for(const c of s){h=Math.imul(h^c.charCodeAt(0),16777619)}return (h>>>0).toString(36)}
function extract(f,raw){
 const [key,authority,category,url,kind]=f;
 const records=new Map();
 const html=raw.replace(/<(script|style|noscript)\b[^>]*>[\s\S]*?<\/\1\s*>/gi,' ');
 const add=(title,href,date='',direct=true)=>{
 title=plain(title).replace(/\s*\|\s*(?:English|Hindi)$/i,'').trim();
 const dir=kind==='directory';href=safe(href,url,dir);
 if(!href||title.length<(dir?3:10)||title.length>350||/[<>]|https?:|access denied|not found|please wait|verify you are human|enable javascript|skip to|view all|read more|copyright|screen reader|sign in|download image/i.test(title))return;
 const host=new URL(href).hostname.replace(/^www\./,'');
 if(dir&&!/\.(gov|nic)\.in$/.test(host))return;
 if(dir&&['igod.gov.in','nic.in','meity.gov.in','passportindia.gov.in'].includes(host))return;
 const id=dir?'WEB-'+host:'MON-'+key+'-'+idFor(href+(direct?'':title));
 if(!records.has(id))records.set(id,{id,title,url:href,category:dir?'Directory':category,authority:dir?host:authority,source:url,date,label:kind==='uidai'?'Uploaded':'Published',direct:dir?false:direct,dir,region:key.startsWith('igod-')?key.slice(5):''})
 };
 if(kind==='rss'){
 for(const [,item] of raw.matchAll(/<item\b[^>]*>([\s\S]*?)<\/item>/gi)){
 const get=k=>plain(item.match(new RegExp('<'+k+'[^>]*>([\\s\\S]*?)</'+k+'>','i'))?.[1]||'');
 const d=Date.parse(get('pubDate'));let l=get('link');if(l&&/PRID=/i.test(l))add(get('title'),l,Number.isFinite(d)?day(d):'')
 }
 }else{
 for(const a of html.matchAll(/<a\s+[^>]*?href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)){
 let [,h,t]=a;t=plain(t);if(!t)t=a[0].match(/\btitle=["']([^"']+)/i)?.[1]||'';
 if(kind==='directory'){if(/^https?:\/\//i.test(h))add(t,h);continue}
 if(kind==='pdf'&&/\.pdf\b/i.test(h)){
  if(t.length<12){const pos=html.lastIndexOf('<tr',a.index);if(pos>=0&&pos>a.index-1300)t=plain(html.slice(pos,a.index)).replace(/^\d+\s+/,'')}
  if(key!=='dp'||/gazette|राजपत्र/i.test(t))add(t,h)
 }
 if(kind==='court'&&(/\.pdf\b|\/view-pdf\//i.test(h))&&/order|judg|court|case|petition|versus| v[s.]|circular|notice|202[0-9]/i.test(t))add(t,h);
 if(kind==='law'&&/\/(?:handle|bitstream)\//i.test(h)&&/\b(?:act|regulation|rules|adhiniyam|sanhita)\b/i.test(t))add(t,h);
 if(kind==='parliament'&&/\/(?:handle|bitstream|items|collections)\//i.test(h)&&/debate|committee|report|session|bill|questions?|assembly/i.test(t))add(t,h,'',!h.includes('/collections/'));
 if(kind==='trai'&&/20\d\d|amendment|press release no/i.test(t)&&/\.pdf\b|release|regulation|notification|recommendation|consultation|tariff/i.test(h))add(t,h);
 if(kind==='uidai'&&/\.pdf\b|pdf-preview/i.test(h)&&t.length>14)add(t,h)
 }
 if(kind==='uidai'){
 let lines=html.replace(/<\/?(?:div|span|p|h[1-6]|br|section|li|a|strong|td|tr)\b[^>]*>/gi,'\n').split('\n').map(plain).filter(Boolean);
 for(let i=0;i<lines.length;i++){if(!/uploaded on/i.test(lines[i]))continue;
 let m=lines.slice(i,i+3).join(' ').match(/Uploaded On\s*:?\s*(\d{2})-(\d{2})-(\d{4})/i);if(!m)continue;
 let title=lines.slice(Math.max(0,i-14),i+1).map(t=>t.split(/Doc Type|Uploaded On/i)[0].trim()).reverse().find(t=>t.length>16&&!/^(official memorandums?|gazetted notifications?|authentication documents?|enrolment documents?|circulars?|documents?|download|size|pdf|english|other language|[0-9].*language document|document type|file type|view document)$/i.test(t)&&!/\b(?:MB|KB|size)\b/i.test(t));
 if(title)add(title,url,m[3]+'-'+m[2]+'-'+m[1],false)
 }
 }
 }
 return [...records.values()].slice(0,65)
}
async function getPublic(url){
 let current=url;
 for(let i=0;i<4;i++){
 const res=await fetch(current,{redirect:'manual',signal:AbortSignal.timeout(10500),headers:{accept:'text/html,application/rss+xml,application/xml,text/xml','user-agent':'IndiaEvidenceLibrary/1.0 (public index; daily check)'}});
 if([301,302,303,307,308].includes(res.status)){
 const next=safe(res.headers.get('location')||'',current);await res.body?.cancel();if(!next||next===current)throw Error('Unsupported redirect');current=next;continue
 }
 if(!res.ok){await res.body?.cancel();throw Error('HTTP '+res.status)}
 if(!res.body||/application\/pdf|image\//i.test(res.headers.get('content-type')||''))throw Error('Unexpected format');
 const reader=res.body.getReader(),decoder=new TextDecoder();let all='',size=0;
 for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>3000000){await reader.cancel();throw Error('Page too large')}all+=decoder.decode(value,{stream:true})}
 return all+decoder.decode()
 }throw Error('Too many redirects')
}

const read=name=>fs.readFileSync(name,'utf8');
const template=read('index.html');
const marker=/^const DAILY=(\{.*\});\r?$/m;
const initial=JSON.parse(template.match(marker)[1]);
const base=JSON.parse(template.match(/^const DATA=(\{.*\});\r?$/m)[1]);
const current=fs.existsSync('updates.json')?JSON.parse(read('updates.json')):initial;
const safeText=(v)=>typeof v==='string'&&v.length>=3&&v.length<=350&&!/(?:[<>]|[a-z0-9_.-]+@[a-z0-9.-]+\.|(?:\d[ -]?){12}|[a-z]+:\/\/|\b(?:password|one time password|aadhaar number\s*[:=])\b)/i.test(v);
function validate(row){
 if(!row?.url||!safeText(row.title)||!row.id||!/^[a-z0-9.-]+$/i.test(row.id))return false;
 const u=new URL(row.url);
 if(u.protocol!=='https:'||u.username||u.password||u.port||!goodHost(u.hostname)||row.url.length>1100)return false;
 if(/[?&](?:password|signed|access_token|token|secret|session|email|auth|user|redirect|returnurl|apikey)=/i.test(row.url))return false;
 return !row.source||!!safe(row.source,row.source);
}
function key(r){
 const u=new URL(r.url);u.hostname=u.hostname.replace(/^www\./,'');u.hash='';
 if(r.dir)return 'domain:'+u.hostname;
 const prid=u.searchParams.get('PRID');if(prid&&u.hostname==='pib.gov.in')return 'release:'+prid;
 return (r.direct||u.pathname.toLowerCase().endsWith('.pdf'))?'file:'+u.href:'record:'+u.href+' '+r.title.toLowerCase().replace(/\s+/g,' ').trim()
}
async function buildNext(prev,fetchPage){
 const date=day(),all=new Map(prev.items.map(r=>[key(r),r])),ids=new Set([...base.docs,...prev.items].map(x=>x.id));
 const seed=new Set([...base.docs.map(key),...base.directory.list.map(x=>'domain:'+x[1].replace(/^www\./,''))]);
 const old=new Map((prev.health||[]).map(x=>[x.name,x]));
 const logs=[],checked=[],failed=[];let added=0;
 for(const f of feeds()){
  const name=f[1]+' · '+f[2],url=f[3],prior=old.get(name);
  const log={name,url,seen:0,ok:prior?.ok||'',error:''};
  try {
   const raw=await fetchPage(url);
   const rows=extract(f,raw).filter(validate);
   if(!rows.length)throw Error('No usable entries');
   for(const r of rows){
    const id=key(r);if(seed.has(id))continue;
    let existing=all.get(id);
    if(existing){existing.last=date;continue}
    if(ids.has(r.id))continue;
    ids.add(r.id);all.set(id,{...r,first:date,last:date});added++
   }
   log.seen=rows.length;log.ok=date;checked.push(name)
  }catch(err){
   log.error=/^(HTTP \d+|Unsupported redirect|Too many redirects|No usable entries|Unexpected format|Page too large)$/.test(err.message)?err.message:'Source unavailable';
   failed.push(name)
  }
  logs.push(log)
 }
 const history=prev.history.filter(h=>h.date!==date);
 const same=prev.history.find(h=>h.date===date);
 const summary={date,added:added+(same?.added||0),checked,failed};
 if(same&&!prev.health)summary.checked=[...new Set([...checked,...same.checked])];
 return {edition:checked.length?date:prev.edition,history:[summary,...history].slice(0,90),
  health:logs,items:[...all.values()].sort((a,b)=>b.first.localeCompare(a.first)||a.id.localeCompare(b.id))}
}
function render(data){
 assert.equal(base.docs.length,399);assert.equal(base.directory.list.length,3254);
 assert(data.items.length>=initial.items.length&&data.items.every(validate));
 assert.equal(new Set(data.items.map(x=>x.id)).size,data.items.length);
 const encoded=JSON.stringify(data).replaceAll('<','\\u003c').replaceAll('\u2028','\\u2028').replaceAll('\u2029','\\u2029');
 const final=template.replace(marker,()=> 'const DAILY='+encoded+';');
 const js=final.split('<script>')[1].split('</script>')[0];
 new Function(js);
 const check=runInNewContext(js.split('document.querySelectorAll')[0]+';index();[docs.length,web.length,searchPool(docs,parse("RTI Act"))[0].id,docs.filter(x=>x.legacy).length,guides.length]',{URL,document:{documentElement:{dataset:{}}}},{timeout:8000});
 assert(check[0]>=409&&check[1]>=3254&&check[2]==='IND-3'&&check[3]===226&&check[4]===18);
 assert.deepEqual(JSON.parse(final.match(marker)[1]),data);
 console.log('Index verified:',check[0],'records and',check[1],'websites.');
 return final
}
if(process.argv.includes('--test')){
 const fake=async url=>url.includes('pib.gov.in/')?'<rss><item><title>Example public report for test</title><link>https://pib.gov.in/PressReleasePage.aspx?PRID=111111</link><pubDate>Mon, 21 Dec 2026 15:00:00 GMT</pubDate></item></rss>':url.includes('igod.gov.in/')?'<a href="https://example.invalid/">Bad portal</a><a href="https://example.nic.in/">Example State Department</a>':url.includes('uidai.gov.in/en/circulars')?'<p>New eligibility circular for test</p><p>Circulars</p><span>Uploaded On:21-12-2026</span>':'<html></html>';
 const a=await buildNext(structuredClone(initial),fake);
 assert.equal(a.items.length,initial.items.length+3);
 const b=await buildNext(structuredClone(a),fake);
 assert.equal(a.items.length,b.items.length);
 const trouble=await buildNext(structuredClone(b),async()=>{throw Error('HTTP 503')});
 assert.deepEqual(trouble.items,b.items);assert.equal(trouble.history[0].failed.length,feeds().length);
 assert(!safe('https://uidai.gov.in.example.org','https://uidai.gov.in/'));
 assert(!safe('https://user:pw@uidai.gov.in','https://uidai.gov.in/'));
 assert(!safeText('a<script>unsafe'));
 render(current);render(a);
 console.log('Tests passed. No sample data saved.')
}else{
 const offline=process.argv.includes('--build');
 const data=offline?current:await buildNext(current,getPublic);
 const out=render(data);
 fs.mkdirSync('public',{recursive:true});
 fs.writeFileSync('public/index.html',out);fs.writeFileSync('public/updates.json',JSON.stringify(data));
 if(!offline)fs.writeFileSync('updates.json',JSON.stringify(data,null,2)+'\n');
 const stats=data.history[0];
 console.log('Checked',stats.checked.length,'lists,',stats.failed.length,'failed,',stats.added,'added on',stats.date);
 if(!offline&&stats.failed.length)console.log('::warning::Some source lists were unavailable. Earlier records retained. See the public update log.');
 if(!offline&&stats.failed.length===feeds().length&&process.env.GITHUB_EVENT_NAME==='schedule')throw Error('No live sources available. Keeping the last successful deployment.')
}
