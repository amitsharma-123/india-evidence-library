"""Public Aadhaar Library catalogue job. Python 3.11+, no external dependencies."""
import argparse, concurrent.futures, datetime as dt, gzip, hashlib, html, http.client
import io, ipaddress, json, os, re, socket, ssl, threading, time, urllib.robotparser
from collections import Counter, defaultdict
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit, urljoin, parse_qsl, unquote
from xml.etree import ElementTree as ET
from email.utils import parsedate_to_datetime

IST = dt.timezone(dt.timedelta(hours=5,minutes=30))
def now(): return dt.datetime.now(IST).isoformat(timespec="seconds")
DAY=now()[:10]
NAME='AadhaarLibrary'
AGENT=NAME+'/2.1 (public notices; +https://github.com/'+os.environ.get('GITHUB_REPOSITORY','public/aadhaar-library')+')'
CONTEXT=ssl.create_default_context()
T=Path('index.html').read_text(encoding='utf-8')
def decode(key): return json.loads(re.search('^const '+key+r'=(.*);$',T,re.M)[1])
def js(obj): return json.dumps(obj,ensure_ascii=False,separators=(',',':')).replace('<',r'\u003c').replace('\u2028',r'\u2028').replace('\u2029',r'\u2029')
BASE=decode('DATA')
SEED=decode('DAILY')
PRIOR=Path('updates.json')
def read(): return json.loads(PRIOR.read_text('utf8')) if PRIOR.exists() else SEED
def norm(s):return re.sub(r'\s+',' ',html.unescape(s or '')).strip()
def govt(host):return bool(re.fullmatch(r'(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(gov|nic)\.in',host) or host in ('sansad.in','elibrary.sansad.in'))
def root(host):return host.removeprefix('www.')
def host(url):return urlsplit(url).hostname or ''
def domain(url):return root(host(url))
def permitted(url):
    try:
        u=urlsplit(url)
        return (u.scheme=='https' and u.netloc==u.hostname and govt(u.hostname or '') and len(url)<750
                and not re.search(r'[\s\\<>"\x00-\x1f]|(?:token|passw|authkey|sessionid|saml|redirect|returnurl|phone=|email=|login|logout|javascript:|@)|(?:\d[ -]?){12}',unquote(unquote(url)),re.I))
    except (TypeError,ValueError):return False
def resolve(src,u):
    try:
        u=urljoin(src,html.unescape(u).strip()).split('#')[0]
        same=domain(src)==domain(u)
        if not same and (domain(src),domain(u)) not in {('uidai.gov.in','backend.uidai.gov.in'),('sci.gov.in','api.sci.gov.in'),('dopt.gov.in','documents.doptcirculars.nic.in'),('doptcirculars.nic.in','documents.doptcirculars.nic.in')}: return ''
        if u.startswith('http://'):u='https://'+u[7:]
        return u if permitted(u) and u!=src else ''
    except (ValueError,TypeError):return ''
def title_ok(t):
    return 5<=len(t)<=290 and not re.search(r'[<>@\x00-\x1f\u202a-\u202e\u2066-\u2069]|https?:|(?:\d[ .-]?){10}|(?:enter|share|provide|submit) (?:your )?(?:aadha+a?r number|OTP)|sign in|log ?in|password|screen reader|skip to|^(\W|\d)*$',t,re.I)
def relevant(s):return bool(re.search(r'\b(?:aadha+r|adha+r|uidai|aebas|aeps)\b|unique identification authority of india|आधार(?:\s*(?:कार्ड|संख्या|क्रमांक|प्रमाण|पंजी|नामांकन|सेवा|अपडेट|लिंक|सीड|सक्षम|आधारित|अधिनियम|नम्बर|नंबर|सत्यापन|संशोधन)|$)|यूआईडीएआई|आधारशी|ஆதார்|ఆధార్|ಆಧಾರ್|આધાર કાર્ડ|ਆਧਾਰ ਕਾਰਡ|আধার|ଆଧାର|ആധാർ',s,re.I))
def source_list(old):
    rows={root(r[1]):r[1] for r in BASE['directory']['list']}
    for r in old.get('items',[]):
        if r.get('dir') and permitted(r['url']): rows.setdefault(domain(r['url']),host(r['url']))
    if not (len(rows)>=3257 and all(govt(h) for h in rows.values())): raise ValueError('Directory incomplete, refusing partial publication')
    return sorted(rows.values())
class Skip(Exception):pass
def address(h):
    # Pin the TLS connection to a checked public address. Never follow arbitrary links.
    ips=socket.getaddrinfo(h,443,socket.AF_INET,socket.SOCK_STREAM)
    allowed=[i[4][0] for i in ips if ipaddress.ip_address(i[4][0]).is_global]
    if not allowed:raise Skip('unreachable')
    return allowed[0]
class PublicTLS(http.client.HTTPSConnection):
    def connect(self):
        s=socket.create_connection((address(self.host),443),self.timeout)
        self.sock=CONTEXT.wrap_socket(s,server_hostname=self.host)
def request(url,timeout,limit):
    if not permitted(url):raise Skip('outside scope')
    u=urlsplit(url); c=PublicTLS(u.hostname,timeout=timeout,context=CONTEXT)
    try:
        c.request('GET',u.path+('?' + u.query if u.query else ''),headers={'User-Agent':AGENT,'Accept':'text/html,application/xhtml+xml,application/rss+xml,application/xml,application/json,text/plain,*/*;q=0.2','Accept-Encoding':'gzip, identity','Connection':'close'})
        r=c.getresponse()
        if r.status!=200:return r.status,r.getheader('location') or '',''
        typ=(r.getheader('Content-Type') or '').lower()
        if 'application/pdf' in typ: return 200,typ,'PDF' if r.read(5)==b'%PDF-' else ''
        if not any(x in typ for x in ['text/','xml','json']) and typ:raise Skip('unsupported response')
        raw=r.read(limit+1)
        if len(raw)>limit:raise Skip('size limit')
        if r.getheader('Content-Encoding','').lower()=='gzip':
            raw=gzip.GzipFile(fileobj=io.BytesIO(raw)).read(limit+1)
        if len(raw)>limit:raise Skip('size limit')
        return 200,typ,raw.decode('utf-8-sig','replace')
    finally:c.close()
def reason(err):
    if isinstance(err,Skip):return str(err)
    if isinstance(err,ssl.SSLError):return 'TLS unavailable'
    if isinstance(err,TimeoutError):return 'timeout'
    return 'unreachable'
locks=defaultdict(threading.Lock);robots={};after={}
def rules(url,timeout):
    h=host(url)
    if h in robots:return robots[h]
    u='https://'+h+'/robots.txt'
    for _ in range(6):
        code,info,raw=request(u,timeout,512000)
        if code in (301,302,303,307,308):
            u=resolve(u,info)
            if not u:raise Skip('robots redirect outside scope')
            continue
        # RFC 9309 section 2.3.1.3. A missing robots file does not mean
        # a missing page. Explicit disallows, rate limits and server errors still stop access.
        if 400<=code<500 and code not in (401,407,429,451):raw=''
        elif code!=200:raise Skip('robots HTTP '+str(code))
        if code==200 and re.search(r'<(?:html|!doctype)\b',raw,re.I):
            if re.search('CAPTCHA|access denied|blocked|verify you',raw,re.I):raise Skip('access restricted')
            raw=''
        rp=urllib.robotparser.RobotFileParser()
        rp.parse(raw.splitlines())
        robots[h]=rp
        return rp
    raise Skip('robots redirect limit')
def load(url,special=False):
    timeout=19 if special else 11
    for _ in range(5):
        if not permitted(url):raise Skip('outside scope')
        h=host(url)
        with locks[h]:
            rp=rules(url,timeout)
            if not rp.can_fetch(NAME,url):raise Skip('robots exclusion')
            delay=rp.crawl_delay(NAME) or 1
            if delay>15:raise Skip('deferred by policy')
            pause=after.get(h,0)-time.monotonic()
            if pause>0:time.sleep(pause)
            after[h]=time.monotonic()+delay
            code,info,raw=request(url,timeout,4000000 if special else 1800000)
        if code in (301,302,303,307,308):
            url=resolve(url,info)
            if not url:raise Skip('redirect outside scope')
            continue
        if code!=200:raise Skip('HTTP '+str(code))
        if re.search(r'<title[^>]*>[^<]*(?:captcha|forbidden|request rejected|not found|access denied|just a moment|site under maintenance|attention required|error 4\d\d|blocked)',raw,re.I) or ('<html' in raw.lower() and len(raw)<3500 and re.search(r'cloudflare|verify you are human|enable javascript|request rejected|captcha',raw,re.I)):raise Skip('access restricted')
        return url,raw
    raise Skip('redirect limit')

class Page(HTMLParser):
    def __init__(self,raw):
        super().__init__(convert_charrefs=True)
        self.links=[];self.words=[];self.ignore=0;self.a=None;self.row=[]
        self.feed(raw);self.close()
    def handle_starttag(self,tag,attrs):
        if tag in ('style','script','template','noscript'):self.ignore+=1
        if self.ignore:return
        if tag in ('tr','article','li'):self.row=[]
        if tag=='a':
            d=dict(attrs);self.a=(d.get('href') or '',d.get('title') or d.get('aria-label') or '',[])
        if tag=='img' and self.a:self.a[2].append(dict(attrs).get('alt') or '')
    def handle_endtag(self,tag):
        if tag in ('style','script','template','noscript'):self.ignore=max(0,self.ignore-1)
        if tag=='a' and self.a:
            href,title,p=self.a
            txt=norm(' '.join(p))
            if len(txt)<6 and title:txt=norm(title)
            self.links.append((txt,href,norm(' '.join(self.row[-6:]))))
            self.a=None
    def handle_data(self,s):
        if self.ignore:return
        x=norm(s)
        if x:
            self.words.append(x);self.row.append(x)
            if self.a:self.a[2].append(x)
def parse_home(url,raw):
    if not re.search(r'<(?:html|head|[aA]\s+)',raw,re.I):raise Skip('unsupported response')
    p=Page(raw)
    if len(p.words)<5 or len(p.links)<2:raise Skip('no readable links')
    out={}
    for t,u,_ in p.links:
        if title_ok(t) and relevant(t):
            link=resolve(url,u)
            if link and not re.search('download your|verify your|link your|sign up|check status|generate otp',t,re.I):
                out.setdefault(link,(t,link,''))
    return list(out.values())[:15]
def scan_home(h):
    try:
        url,raw=load('https://'+h+'/')
        return 'read',parse_home(url,raw),url
    except Exception as ex:return reason(ex),[],''

# Each fallback is an official listing or a named reference. A reference never
# counts as a working feed. A readable feed can legitimately return zero matches.
FEEDS=[
 ('PIB','Press release','pib',['https://pib.gov.in/RssMain.aspx?ModId=6&Lang=1&Regid=1','https://www.pib.gov.in/AllReleasem.aspx?lang=1&reg=1','https://www.pib.gov.in/AllRelease.aspx?lang=1&reg=46']),
 ('Delhi Police','Gazette','police',['https://www.delhipolice.gov.in/Gazette','https://delhipolice.gov.in/Gazette','https://kpkb.delhipolice.gov.in/Gazette','https://delhipolice.mha.gov.in/Gazette']),
 ('India Code','Act','law',['https://www.indiacode.nic.in/handle/123456789/2160','https://www.indiacode.nic.in/indiacode/handle/123456789/2160','https://www.indiacode.nic.in/indiacode/bitstream/123456789/2160/1/engaadhaar.pdf']),
 ('Parliament of India','Parliament','parl',['https://elibrary.sansad.in/server/api/discover/search/objects?query=Aadhaar&size=40&sort=dc.date.issued,desc','https://elibrary.sansad.in/search?query=Aadhaar','https://elibrary.sansad.in/items/551dc9cc-9c6f-48ea-ae94-b17a4afdf8e2/full','https://sansad.in/getFile/annex/270/AU1159_ZCJRbI.pdf?source=pqars']),
 ('TRAI','Technology','trai',['https://trai.gov.in/notifications/press-release/?page=0','https://www.trai.gov.in/notifications/press-release','https://www.trai.gov.in/']),
 ('DoPT','Government notices','dopt',['https://dopt.gov.in/archives?page=orders-and-notices','https://dopt.gov.in/documents/orders-and-notices','https://dopt.gov.in/','https://doptcirculars.nic.in/CircularSearch.aspx','https://documents.doptcirculars.nic.in/D2/D02est/11013-9-2014-Estt-A-3.pdf']),
 ('Supreme Court of India','Courts','court',['https://www.sci.gov.in/']),
 *[('UIDAI',cat,'uid',['https://uidai.gov.in/en/'+path]) for cat,path in [('Official Memorandum','official-memorandums'),('Circular','circulars'),('Gazette','gazetted-notifications'),('Authentication','authentication-documents'),('Enrolment & Update','enrolment-documents'),('Press release','press-releases')]]]
def date(s):
    try:
        m=re.search(r'\b(\d{1,2})[./-](\d{1,2})[./-](20\d\d)\b',s)
        if m:return dt.date(*map(int,m.groups()[::-1])).isoformat()
        return parsedate_to_datetime(s).astimezone(IST).date().isoformat()
    except Exception:return ''
def listing(kind,url,raw):
    items=[];seen=0;mode='listing'
    def add(t,l,d=''):
        nonlocal seen
        t=norm(t)
        if not l or not permitted(l) or not title_ok(t):return
        seen+=1
        if relevant(t) or kind=='uid':
            items.append((t,l,d))
    if raw=='PDF':
        # Verify the PDF signature only, never imply a fresh list from a static PDF.
        return 'reference',1,[]
    if kind=='parl' and raw.strip().startswith('{'):
        objs=json.loads(raw)['_embedded']['searchResult']['_embedded']['objects']
        for o in objs:
            item=o.get('_embedded',{}).get('indexableObject',{})
            uid=item.get('uuid','')
            if not re.fullmatch('[a-f0-9-]{36}',uid): continue
            title=item.get('name','')
            issued=item.get('metadata',{}).get('dc.date.issued',[{}])[0].get('value','')[:10]
            add(title,'https://elibrary.sansad.in/items/'+uid,issued if re.fullmatch(r'\d{4}-\d\d-\d\d',issued) else '')
    elif kind=='pib' and re.search(r'<(?:rss|feed)\b',raw,re.I):
        if '<!ENTITY' in raw:raise Skip('invalid feed')
        for row in ET.fromstring(raw).iter():
            if row.tag.split('}')[-1] not in ('item','entry'):continue
            fields={i.tag.split('}')[-1]:(i.text or i.get('href') or '') for i in row}
            l=resolve(url,fields.get('link') or fields.get('guid',''))
            if l and re.search(r'\bPRID=\d+',l,re.I):add(fields.get('title',''),l,date(fields.get('pubDate','')))
    else:
        p=Page(raw);body=' '.join(p.words)
        if kind=='uid':
            for i,line in enumerate(p.words):
                if 'press-releases' in url and date(line):
                    for caption in p.words[max(i-7,0):i][::-1]:
                        caption=re.sub(r'\s*\|?\s*English$','',caption,flags=re.I)
                        if len(caption)>24 and not re.search('language document|explore official|press releases|download|file size',caption,re.I):
                            add(caption,url,date(line));break
                if 'uploaded on' not in line.lower():continue
                d=date(' '.join(p.words[i:i+3]))
                for t in p.words[max(i-13,0):i+1][::-1]:
                    t=re.split(r'Doc Type|Uploaded On',t,flags=re.I)[0].strip()
                    if len(t)>16 and not re.search(r'^(?:official memorandums?|gazetted notifications?|authentication documents?|enrolment documents?|circulars?|download|size|other language|document type|view document|file type|[0-9].*language document)$|\b(?:mb|kb|size|pdf)\b',t,re.I):
                        if d:add(t,url,d)
                        break
        for t,u,row in p.links:
            l=resolve(url,u)
            if not l:continue
            if kind=='pib' and re.search(r'\bPRID=\d+',l,re.I):add(t,l)
            if kind=='parl' and re.search('/(?:items|handle)/',l) and relevant(t):add(t,l)
            if kind=='law' and re.search(r'/handle/|/bitstream/|\.pdf',l,re.I) and re.search(r'act|rule|regulation|aadhaar',t,re.I):add(t,l)
            if kind=='uid' and re.search(r'\.pdf\b|pdf-preview',l,re.I) and len(t)>18 and not re.search('download|file size|view document',t,re.I):add(t,l)
            if kind in ('trai','court','dopt','police') and re.search(r'\.pdf\b|/view-pdf/|/gazettefile/|/press-release/|/whats-new/|/orders-and-notices/',l,re.I):
                if len(t)<15 or re.match(r'view|download',t,re.I):t=row
                if kind!='police' or re.search(r'gazette|राजपत्र',t,re.I):add(t,l)
        if kind=='police':
            issues=re.findall(r'delhi police gazette\s+\w+\s+20\d\d',body,re.I)
            if issues:seen=max(seen,len(issues))
        if kind=='law' and relevant(body) and re.search(r'Act ID|Section 1\.|201618|Enactment Date',body,re.I):
            seen=max(seen,1)
            for t in p.words:
                if len(t)>25 and relevant(t) and re.search('regulations|rules|amendment',t,re.I):add(t,url)
        if kind=='parl' and '/items/' in url and relevant(body) and 'dc.' in body:
            mode='reference';seen=max(1,seen)
        if kind=='dopt' and 'Orders and Notices' in body and 'Published Date' in body:
            seen=max(seen,body.count('Published Date'))
            for t in p.words:
                if relevant(t):add(t,url)
        if kind=='dopt' and not seen:
            for i,t in enumerate(p.words):
                if re.search(r'\b(?:AEBAS|Aadhaar|Aadhar)\b',t,re.I) and len(t)>24:
                    add(t,url)
        if kind=='pib' and re.search('Displaying 0 Press Releases',body,re.I):return 'listing',0,[]
    if not seen:
        if not raw.strip():raise Skip('empty response')
        if '<app-root' in raw or 'id="root"' in raw:raise Skip('requires JavaScript')
        raise Skip('no readable entries')
    return mode,seen,list(dict.fromkeys(items))[:100]
def check_feed(f):
    org,cat,kind,urls=f;attempts=[];best=None
    for u in urls:
        try:
            dest,raw=load(u,True)
            mode,count,rows=listing(kind,dest,raw)
            attempts.append({'url':u,'status':mode})
            best=(dest,mode,count,rows)
            if kind!='pib' or rows or u!=urls[0]:break
        except Exception as ex:attempts.append({'url':u,'status':reason(ex)})
    dest,mode,count,rows=best or (urls[0],'unavailable',0,[])
    return {'name':org+' · '+cat,'url':dest,'mode':mode,'seen':count,'matches':len(rows),'attempts':attempts,'error':'' if best else attempts[-1]['status']},rows

def key(r):
    u=urlsplit(r['url'])
    h=root(u.hostname)
    if h=='pib.gov.in':
        for k,v in parse_qsl(u.query):
            if k.lower()=='prid':return 'PIB-'+v
    return h+u.path.rstrip('/')+'?'+u.query+('' if r.get('direct') or u.path.lower().endswith('.pdf') else ' '+norm(r['title']).casefold())
def matches(r):
    return r.get('authority')=='UIDAI' or relevant(r.get('title',''))
def build(old,homes,results,started):
    directory=[r for r in old['items'] if r.get('dir') and permitted(r['url'])]
    known={key(r) for r in BASE['docs']};saved={};health=[];added=0
    for r in old['items']:
        if r.get('dir') or not matches(r) or not permitted(r['url']) or not title_ok(r['title']):continue
        if key(r) not in known:saved[key(r)]=r
    def keep(org,cat,source,entry):
        nonlocal added
        t,url,d=entry
        if not permitted(url) or not permitted(source) or not title_ok(t):return
        item=dict(title=t,url=url,source=source,category=cat,authority=org,date=d,label='Uploaded' if org=='UIDAI' else 'Published',direct=url!=source,dir=False,region='',first=DAY,last=DAY)
        k=key(item)
        if k in known:return
        if k in saved:saved[k]['last']=DAY;return
        item['id']='AUTO-'+hashlib.sha256(k.encode()).hexdigest()[:20]
        saved[k]=item;added+=1
    previous={s['name']:s for s in old.get('health',[])}
    for f,(log,rows) in zip(FEEDS,results):
        log['ok']=DAY if log['mode']=='listing' else previous.get(log['name'],{}).get('ok','')
        health.append(log)
        for entry in rows:keep(f[0],f[1],log['url'],entry)
    last=old.get('sites',{});sites={}
    for h,(status,rows,url) in sorted(homes.items()):
        sites[h]=[status,len(rows),DAY if status=='read' else last.get(h,['',0,''])[2]]
        for entry in rows:keep(h,'Public notice',url,entry)
    if len(sites)!=len(source_list(old)):raise ValueError('Incomplete pass')
    stats=Counter(x[0] for x in sites.values())
    if not stats['read'] or not any(x['mode']=='listing' for x in health):raise ValueError('No usable sources. Keep last deployment.')
    ready=[x['name'] for x in health if x['mode']=='listing']
    failed=[x['name'] for x in health if x['mode']!='listing']
    history=old.get('history',[])
    summary=dict(date=DAY,checked=ready,failed=failed,visited=len(sites),read=stats['read'],found=sum(bool(x[1]) for x in sites.values()),added=sum(x['first']==DAY for x in saved.values()))
    history=[summary]+[h for h in history if h['date']!=DAY and 'visited' in h][:89]
    print('Sources:',dict(stats),'New records:',added,'Sites checked:',len(sites), flush=True)
    return dict(parser=3,version=2,edition=DAY,started=started,finished=now(),sites=sites,stats=dict(stats),history=history,health=health,items=directory+sorted(saved.values(),key=lambda x:(x.get('first',''),x['id']),reverse=True))
def refresh(old):
    start=now();hosts=source_list(old);homes={}
    print('Starting public content checks for',len(hosts),'listed sites',flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as feeds, concurrent.futures.ThreadPoolExecutor(max_workers=42) as workers:
        tasks=[feeds.submit(check_feed,f) for f in FEEDS]
        pending={workers.submit(scan_home,h):h for h in hosts}
        for future in concurrent.futures.as_completed(pending):
            homes[pending[future]]=future.result()
            if len(homes)%400==0:print(len(homes),'public sites processed',flush=True)
    return build(old,homes,[f.result() for f in tasks],start)
def publish(data):
    expected=source_list(data)
    assert len(expected)==len(data['sites']) and set(expected)==set(data['sites'])
    assert data['version']==2 and sum(data['stats'].values())==len(expected)
    assert len(data['health'])==len(FEEDS) and len({x['id'] for x in data['items']})==len(data['items'])
    for r in data['items']:
        assert permitted(r['url']) and (not r.get('source') or permitted(r['source'])) and (r.get('dir') or matches(r))
    for x in data['health']:
        print(x['name'],x['mode'],x['seen'],'entries,',x['matches'],'Aadhaar matches.',[a['status'] for a in x.get('attempts',[])])
    print('Coverage',data['history'][0])
    out=Path('public');out.mkdir(exist_ok=True)
    final=re.sub(r'^const DAILY=.*;$',lambda m:'const DAILY='+js(data)+';',T,count=1,flags=re.M)
    assert json.loads(re.search(r'^const DAILY=(.*);$',final,re.M)[1])==data
    (out/'index.html').write_text(final,encoding='utf8')
    (out/'updates.json').write_text(js(data),encoding='utf8')
    (out/'coverage.json').write_text(js({k:data[k] for k in ['started','finished','stats','health','history']}),encoding='utf8')
    PRIOR.write_text(json.dumps(data,ensure_ascii=False,indent=1)+'\n',encoding='utf8')
def tests():
    assert len(BASE['directory']['list'])==3254
    assert all(not permitted(url) for url in ['http://uidai.gov.in/','https://uidai.gov.in.fake.com','https://127.0.0.1','https://x@uidai.gov.in','https://uidai.gov.in:444','https://uidai.gov.in/?token=123'])
    assert not resolve('https://uidai.gov.in','https://pib.gov.in/')
    assert not title_ok('Please share 1111 2222 3333')
    assert not relevant('General court calendar') and relevant('Aadhaar update') and relevant('आधार कार्ड')
    assert '<' not in js({'title':'</script>'})
    p='<html><title>Official website</title><p>Notices</p><a href="/one.pdf">New Aadhaar update</a><a href="/two">Other news</a><a href="https://example.org">Aadhaar scam</a></html>'
    assert len(parse_home('https://uidai.gov.in/',p))==1
    m=listing('pib','https://pib.gov.in/rss','<rss><channel><item><title>New UIDAI notice today</title><link>https://www.pib.gov.in/PressReleasePage.aspx?PRID=1234</link></item></channel></rss>')
    assert m[1]==1 and len(m[2])==1
    assert listing('pib','https://www.pib.gov.in/AllRelease.aspx','<a href="/PressReleasePage.aspx?PRID=3456">Other official news</a>')[2]==[]
    assert listing('law','https://www.indiacode.nic.in/','PDF')[0]=='reference'
    print('Safety, filtering and source parser tests passed')
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--test',action='store_true');a.add_argument('--build',action='store_true');a.add_argument('--feeds',action='store_true');a.add_argument('--retry',action='store_true');args=a.parse_args()
    tests()
    if not args.test:
        data=read()
        if (args.feeds or args.retry or (args.build and data.get('parser')!=3)) and data.get('version')==2:
            # Preserve the directory pass and retry just the named publications.
            prev=data
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:results=list(pool.map(check_feed,FEEDS))
            for x,_ in results:print(x['name'],x['mode'],x['seen'],'read.',[a['status'] for a in x['attempts']],flush=True)
            homes={h:(s[0],[],'') for h,s in prev['sites'].items()}
            retried=[]
            if args.retry or (args.build and not prev.get('parser')):
                retried=[h for h,s in prev['sites'].items() if s[0] in ('timeout','robots unavailable','unreachable')]
                print('Retrying',len(retried),'incomplete requests')
                with concurrent.futures.ThreadPoolExecutor(max_workers=44) as pool:
                    tasks={pool.submit(scan_home,h):h for h in retried}
                    for i,f in enumerate(concurrent.futures.as_completed(tasks),1):
                        homes[tasks[f]]=f.result()
                        if i%400==0:print(i,'rechecks complete',flush=True)
            data=build(prev,homes,results,prev['started'])
            for h,s in prev['sites'].items():
                if h not in retried:data['sites'][h]=s
            data['history'][0]['found']=sum(bool(s[1]) for s in data['sites'].values())
            data['directoryFinished']=data['finished'] if retried else prev.get('directoryFinished',prev['finished'])
        elif not args.build or data.get('version')!=2:data=refresh(data)
        publish(data)

