"""Public Aadhaar Library catalogue job. Python 3.11+, no external dependencies."""
import random, sys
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
AGENT=NAME+'/3.0 (public notices; +https://github.com/'+os.environ.get('GITHUB_REPOSITORY','public/aadhaar-library')+')'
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
        return (u.scheme=='https' and u.netloc==u.hostname and u.hostname and all(ord(c)>32 and ord(c)!=127 for c in url) and govt(u.hostname or '') and len(url)<750
                and not re.search(r'[\s\\<>"\x00-\x1f]|(?:token|passw|authkey|sessionid|saml|redirect|returnurl|phone=|email=|login|logout|javascript:|@)|(?:\d[ -]?){12}',unquote(unquote(url)),re.I))
    except (TypeError,ValueError):return False
def resolve(src,u):
    try:
        u=urljoin(src,html.unescape(u).strip()).split('#')[0]
        same=domain(src)==domain(u)
        if not same and (domain(src),domain(u)) not in {('indiacode.nic.in','indiacode.gov.in'),('sci.gov.in','cdnbbsr.s3waas.gov.in'),('uidai.gov.in','backend.uidai.gov.in'),('sci.gov.in','api.sci.gov.in'),('dopt.gov.in','documents.doptcirculars.nic.in'),('doptcirculars.nic.in','documents.doptcirculars.nic.in')}: return ''
        if u.startswith('http://'):u='https://'+u[7:]
        return u if permitted(u) and u!=src else ''
    except (ValueError,TypeError):return ''
def sensitive(t):
    return bool(re.search(r'\b(?:beneficiar(?:y|ies)|pensioners|students?|residents?|applicants?)\b.{0,60}(?:aadha+r|adha+r)|(?:aadha+r|adha+r).{0,65}(?:beneficiar(?:y|ies)|pensioners|applicants?)\b|(?:list|detail[s]?) of (?:inactive|unseeded|invalid|unlinked)|[\u0966-\u096f]{10,}|[\d]{4}[- .]+[\d]{4}[- .]+[\d]{4}',t,re.I))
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
    allowed=[i[4][0] for i in ips if ipaddress.ip_address(i[4][0]).is_global and not ipaddress.ip_address(i[4][0]).is_multicast]
    if not allowed:raise Skip('unreachable')
    return list(dict.fromkeys(allowed))[:2]
class PublicTLS(http.client.HTTPSConnection):
    def connect(self):
        deadline=time.monotonic()+self.timeout
        last=None
        ips=address(self.host)
        for pos,ip in enumerate(ips):
            left=deadline-time.monotonic()
            if left<=0:raise TimeoutError()
            try:
                with socket.create_connection((ip,443),left/(len(ips)-pos)) as s:
                    self.sock=CONTEXT.wrap_socket(s,server_hostname=self.host)
                    self.sock.settimeout(self.timeout)
                    return
            except ssl.SSLError:raise
            except OSError as e:last=e
        raise last or TimeoutError()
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
        # 4xx here describes /robots.txt, not the requested homepage.
        # Never relax an actual URL refusal, a parsed exclusion, auth or throttling.
        if code in (204,400,403,404,410):raw=''
        elif code!=200:raise Skip('robots HTTP '+str(code))
        if code==200 and re.search(r'<(?:html|!doctype)\b',raw,re.I):
            if re.search('CAPTCHA|access denied|blocked|verify you',raw,re.I):raise Skip('access restricted')
            raw=''
        rp=urllib.robotparser.RobotFileParser()
        rp.parse(raw.splitlines())
        robots[h]=rp
        return rp
    raise Skip('robots redirect limit')
def load(url,special=False,timeout=None):
    timeout=timeout or (15 if special else 10)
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
            code,info,raw=request(url,timeout,5000000 if special else 3500000)
        if code in (301,302,303,307,308):
            url=resolve(url,info)
            if not url:raise Skip('redirect outside scope')
            continue
        if code!=200:raise Skip('HTTP '+str(code))
        if re.search(r'<title[^>]*>[^<]*(?:bad gateway|site suspended|service unavailable|server error|error 5\d\d|\b404\b|access forbidden|security check|account suspended|domain expired)',raw,re.I):raise Skip('access restricted')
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
    if re.search(r'^(?:log[ -]?in|sign in|please verify you are human|request rejected|access denied|access forbidden|temporarily unavailable|domain for sale|website under construction)\b',' '.join(p.words[:4]),re.I):raise Skip('access restricted')
    if not any(t and u and not u.lower().startswith(('#','javascript:','mailto:','tel:')) for t,u,_ in p.links):raise Skip('no readable links')
    out={}
    for t,u,_ in p.links:
        if title_ok(t) and relevant(t) and not sensitive(t):
            link=resolve(url,u)
            if link and not re.search('download your|verify your|link your|sign up|check status|generate otp',t,re.I):
                out.setdefault(link,(t,link,''))
    return list(out.values())[:15]
def scan_home(h,retry=False):
    try:
        url,raw=load('https://'+h+'/',timeout=19 if retry else 10)
        return 'read',parse_home(url,raw),url
    except Exception as ex:
        status=reason(ex)
    # Only check an equivalent public web name on transport failure.
    # Never try another name for a denied request or a robots restriction.
    base=root(h)
    if retry and status in ('timeout','unreachable') and base.count('.')==2:
        alt=base if base!=h else 'www.'+base
        try:
            url,raw=load('https://'+alt+'/',timeout=9)
            return 'read',parse_home(url,raw),url
        except Exception:
            pass
    return status,[],''

RETRYABLE={'timeout','unreachable','HTTP 500','HTTP 502','HTTP 503','HTTP 504','robots HTTP 500','robots HTTP 502','robots HTTP 503','robots HTTP 504'}
SHARDS=8
def collect(hosts,workers):
    results={}
    def batch(names,retry):
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            tasks={pool.submit(scan_home,h,retry):h for h in names}
            for task in concurrent.futures.as_completed(tasks):
                results[tasks[task]]=task.result()
    batch(hosts,False)
    retry=[h for h,(status,_,_) in results.items() if status in RETRYABLE]
    if retry:
        time.sleep(3)
        batch(retry,True)
    print('Sites',len(results),'retried',len(retry),'read',sum(x[0]=='read' for x in results.values()),flush=True)
    return results
def shard(old,i):
    if i not in range(SHARDS):raise ValueError('Invalid shard')
    hosts=source_list(old)
    random.Random(2026).shuffle(hosts)
    started=now()
    rows=collect(hosts[i::SHARDS],15)
    Path('part-%d.json'%i).write_text(js(dict(started=started,rows=rows)),encoding='utf8')

# Each fallback is an official listing or a named reference. A reference never
# counts as a working feed. A readable feed can legitimately return zero matches.
FEEDS=[
 ('PIB','Press release','pib',['https://pib.gov.in/RssMain.aspx?ModId=6&Lang=1&Regid=1','https://www.pib.gov.in/AllReleasem.aspx?lang=1&reg=1','https://www.pib.gov.in/AllRelease.aspx?lang=1&reg=46']),
 ('Delhi Police','Gazette','police',['https://www.delhipolice.gov.in/Gazette','https://delhipolice.gov.in/Gazette','https://kpkb.delhipolice.gov.in/Gazette','https://delhipolice.mha.gov.in/Gazette']),
 ('India Code','Act','law',['https://indiacode.gov.in/server/api/discover/search/objects?query=Aadhaar&size=40','https://www.indiacode.nic.in/handle/123456789/2160','https://indiacode.gov.in/server/api/core/bitstreams/afb4d7e0-3925-4b37-b1d0-e1398b13e939/content']),
 ('Parliament of India','Parliament','parl',['https://elibrary.sansad.in/server/api/discover/search/objects?query=Aadhaar&size=40&sort=dc.date.issued,desc','https://elibrary.sansad.in/search?query=Aadhaar','https://elibrary.sansad.in/items/551dc9cc-9c6f-48ea-ae94-b17a4afdf8e2/full','https://sansad.in/getFile/annex/270/AU1159_ZCJRbI.pdf?source=pqars']),
 ('TRAI','Technology','trai',['https://trai.gov.in/notifications/press-release/?page=0','https://www.trai.gov.in/notifications/press-release','https://www.trai.gov.in/']),
 ('DoPT','Government notices','dopt',['https://dopt.gov.in/archives?page=orders-and-notices','https://doptcirculars.nic.in/HindiCircular.aspx?Circular=O','https://doptcirculars.nic.in/HindiCircular.aspx?Circular=N','https://documents.doptcirculars.nic.in/D2/D02est/Punctualityinstructionsdated15062024Yt59z.pdf']),
 ('Supreme Court of India','Courts','court',['https://www.sci.gov.in/latest-orders/','https://www.sci.gov.in/notices-and-circulars/','https://www.sci.gov.in/']),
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
        if not l or not permitted(l) or not title_ok(t) or sensitive(t):return
        seen+=1
        if relevant(t) or kind=='uid':
            items.append((t,l,d))
    if raw=='PDF':
        # Verify the PDF signature only, never imply a fresh list from a static PDF.
        return 'reference',1,[]
    if kind in ('law','parl') and raw.strip().startswith('{'):
        objs=json.loads(raw)['_embedded']['searchResult']['_embedded']['objects']
        for o in objs:
            item=o.get('_embedded',{}).get('indexableObject',{})
            uid=item.get('uuid','')
            if not re.fullmatch('[a-f0-9-]{36}',uid) or (kind=='law' and not relevant(item.get('name',''))):continue
            title=item.get('name','')
            issued=item.get('metadata',{}).get('dc.date.issued',[{}])[0].get('value','')[:10]
            add(title,('https://indiacode.gov.in/items/' if kind=='law' else 'https://elibrary.sansad.in/items/')+uid,issued if re.fullmatch(r'\d{4}-\d\d-\d\d',issued) else '')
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
            if kind=='dopt' and 'HindiCircular.aspx' in url:
                l=resolve(url,u.strip().replace(' ','%20'))
                if not l or not l.lower().endswith('.pdf'):continue
                m=re.search(r'\b(\d\d/\d\d/20\d\d)\s+(.+)',row)
                if m and date(m[1]):
                    caption=m[2].removesuffix(t).strip()
                    if len(caption)>4:add(caption,l,date(m[1]))
                continue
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
        if kind=='dopt' and re.search(r'Orders and Notices',body,re.I) and re.search(r'Published Date\s*:?\s*\d{1,2}[./-]\d{1,2}[./-]20\d\d',body,re.I):
            seen=max(seen,len(re.findall(r'Published Date\s*:?\s*\d{1,2}[./-]\d{1,2}[./-]20\d\d',body,re.I)))
            for t in p.words:
                if relevant(t):add(t,url)
        if kind=='pib' and re.search('Displaying 0 Press Releases',body,re.I) and 'Press Information Bureau' in body:return 'listing',0,[]
    if not seen:
        if not raw.strip():raise Skip('empty response')
        if '__NEXT_DATA__' in raw or '<app-root' in raw or 'id="root"' in raw:raise Skip('requires JavaScript')
        raise Skip('no readable entries')
    return mode,seen,list(dict.fromkeys(items))[:100]
# Alternate collections never imply successful access to the primary publisher.
FALLBACK={
 'law':('UIDAI · Acts','https://uidai.gov.in/en/acts'),
 'court':('UIDAI · Judgements','https://uidai.gov.in/en/judgements'),
 'pib':('UIDAI · Press releases','https://uidai.gov.in/en/press-releases')}
def dopt_render(url):
    # Only the public DoPT archive, after an allowed 200 response from load().
    # Use a blank temporary Chrome profile, its standard sandbox, no Actions
    # credentials, no existing browser profile and no general URL input.
    if url!='https://dopt.gov.in/archives?page=orders-and-notices' or os.getenv('RUNNER_OS')!='Linux':
        raise Skip('requires JavaScript')
    import subprocess,tempfile,shutil
    chrome=shutil.which('google-chrome')
    if not chrome:raise Skip('requires JavaScript')
    with tempfile.TemporaryDirectory() as tmp:
        cmd=[chrome,'--headless','--no-first-run','--disable-background-networking',
             '--disable-extensions','--user-data-dir='+tmp+'/profile',
             '--virtual-time-budget=15000','--dump-dom',url]
        try:
            res=subprocess.run(cmd,cwd=tmp,env={'HOME':tmp,'PATH':'/usr/local/bin:/usr/bin:/bin','LANG':'C.UTF-8'},
                              stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=43,check=True)
        except subprocess.SubprocessError:raise Skip('render unavailable')
        if len(res.stdout)>5000000:raise Skip('size limit')
        doc=res.stdout.decode('utf8','replace')
        if not re.search('Orders and Notices',doc,re.I) or re.search(r'<title[^>]*>[^<]*(?:captcha|blocked|forbidden|denied|error)',doc,re.I):raise Skip('no readable entries')
        return doc

def check_feed(f):
    org,cat,kind,urls=f;attempts=[];best=None;other=[]
    for u in urls:
        if best and kind=='dopt' and 'HindiCircular.aspx' not in u:break
        try:
            dest,raw=load(u,True)
            try:
                mode,count,rows=listing(kind,dest,raw)
            except Skip as problem:
                if kind!='dopt' or str(problem)!='requires JavaScript' or dest!=urls[0]:raise
                mode,count,rows=listing(kind,dest,dopt_render(dest))
            attempts.append({'url':u,'status':mode})
            if mode=='reference':
                if not best:best=(dest,mode,count,rows)
                continue
            if best and kind=='dopt' and 'HindiCircular.aspx' in u:
                other.append((dest,count,rows))
            else:best=(dest,mode,count,rows)
            if kind=='dopt' and 'Circular=O' in u:continue
            if kind!='pib' or rows:break
        except Exception as ex:
            attempts.append({'url':u,'status':reason(ex)})
            if reason(ex) in ('robots exclusion','HTTP 429','access restricted','HTTP 403') and kind!='dopt':break
    dest,mode,count,rows=best or (urls[0],'unavailable',0,[])
    for extra,n,matches in other:
        count+=n; rows+=matches
    log=dict(name=org+' · '+cat,url=dest,mode=mode,seen=count,matches=len(rows),attempts=attempts,error='' if best else attempts[-1]['status'])
    if kind=='dopt' and 'HindiCircular.aspx' in dest:
        log['scope']='DoPT CCIS · Hindi listings'
        log['notificationURLs']=[l for _,l,_ in (other[0][2] if other else [])]
    if mode!='listing' and kind in FALLBACK:
        label,u=FALLBACK[kind]
        try:
            end,body=load(u,True)
            state,n,entries=listing('uid',end,body)
            if state!='listing' or not entries:raise Skip('no readable entries')
            log['alternate']={'name':label,'url':end,'seen':len(entries),'titles':[t for t,_,d in entries[:10]]}
            attempts.append({'url':u,'status':'alternate only'})
        except Exception as ex:attempts.append({'url':u,'status':reason(ex)})
    return log,rows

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
    labels={'data.gov.in':'Open Government Data Platform India','pgportal.gov.in':'Centralised Public Grievance Redress and Monitoring System','s3waas.gov.in':'Secure, Scalable and Sugamya Website as a Service'}
    directory=[dict(r,title=labels.get(domain(r['url']),r['title'])) for r in old['items'] if r.get('dir') and permitted(r['url'])]
    known={key(r) for r in BASE['docs']};saved={};health=[];added=0
    for r in old['items']:
        if r.get('dir') or not matches(r) or not permitted(r['url']) or not title_ok(r['title']):continue
        if key(r) not in known:saved[key(r)]=r
    def keep(org,cat,source,entry):
        nonlocal added
        t,url,d=entry
        if not permitted(url) or not permitted(source) or not title_ok(t):return
        item=dict(title=t,url=url,source=source,category=cat,authority=org,date=d,label=('Uploaded' if org=='UIDAI' else 'Order dated' if org=='DoPT' else 'Published'),direct=(url!=source or url.lower().endswith('.pdf') or domain(url)=='pib.gov.in'),dir=False,region='',first=DAY,last=DAY)
        k=key(item)
        if k in known:return
        if k in saved:saved[k]['last']=DAY;return
        item['id']='AUTO-'+hashlib.sha256(k.encode()).hexdigest()[:20]
        saved[k]=item;added+=1
    previous={s['name']:s for s in old.get('health',[])}
    for f,(log,rows) in zip(FEEDS,results):
        log['ok']=DAY if log['mode']=='listing' else previous.get(log['name'],{}).get('ok','')
        health.append(log)
        for entry in rows:
            src=log['url']
            if entry[1] in log.get('notificationURLs',[]):src=f[3][2]
            keep(f[0],f[1],src,entry)
        log.pop('notificationURLs',None)
    # Manually reviewed records are independent of live crawler health.
    for org,cat,t,u,d in [
        ('PIB','Press release','UIDAI opens an Aadhaar Seva Kendra in Mahisagar, Gujarat','https://www.pib.gov.in/PressReleasePage.aspx?PRID=2354342&lang=2&reg=48','2026-12-23'),
        ('DoPT','Government notices','Aadhaar Enabled Biometric Attendance System and punctuality instructions','https://documents.doptcirculars.nic.in/D2/D02est/Punctualityinstructionsdated15062024Yt59z.pdf','2024-06-15')]:
        if not any(x['url']==u for x in BASE['docs']):
            keep(org,cat,u,(t,u,d))
    last=old.get('sites',{});sites={}
    for h,(status,rows,url) in sorted(homes.items()):
        sites[h]=[status,len(rows),DAY if status=='read' else last.get(h,['',0,''])[2]]
        for entry in rows:keep(h,'Public notice',url,entry)
    if set(sites)!=set(source_list(old)):raise ValueError('Incomplete pass')
    stats=Counter(x[0] for x in sites.values())
    if stats['read']<max(1,old.get('stats',{}).get('read',0)//2) or not any(x['mode']=='listing' for x in health):raise ValueError('No usable sources. Keep last deployment.')
    ready=[x['name'] for x in health if x['mode']=='listing']
    failed=[x['name'] for x in health if x['mode']!='listing']
    history=old.get('history',[])
    summary=dict(date=DAY,checked=ready,failed=failed,visited=len(sites),read=stats['read'],found=sum(bool(x[1]) for x in sites.values()),added=sum(x['first']==DAY for x in saved.values()))
    history=[summary]+[h for h in history if h['date']!=DAY and 'visited' in h][:89]
    print('Sources:',dict(stats),'New records:',added,'Sites checked:',len(sites), flush=True)
    return dict(parser=4,version=2,edition=DAY,started=started,finished=now(),sites=sites,stats=dict(stats),history=history,health=health,items=directory+sorted(saved.values(),key=lambda x:(x.get('first',''),x['id']),reverse=True))
def refresh(old,mode):
    start=now()
    hosts=source_list(old)
    partial=mode in ('feeds','retry')
    if partial and set(old.get('sites',{}))!=set(hosts):raise ValueError('No complete baseline')
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as feeds:
        tasks=[feeds.submit(check_feed,f) for f in FEEDS]
        if mode=='merge':
            homes={}
            for i in range(SHARDS):
                part=json.loads(Path('parts/part-%d.json'%i).read_text('utf8'))
                if set(part['rows']) & set(homes):raise ValueError('Duplicate host')
                start=min(start,part['started'])
                homes.update(part['rows'])
            if set(homes)!=set(hosts):raise ValueError('Missing host')
        elif partial:
            homes={h:(s[0],[],'') for h,s in old['sites'].items()}
            retried={h for h,s in old['sites'].items() if mode=='retry' and s[0] in RETRYABLE}
            if retried:homes.update(collect(sorted(retried),30))
        else:homes=collect(hosts,36)
        results=[f.result() for f in tasks]
    data=build(old,homes,results,old['started'] if partial else start)
    if partial:
        for h,s in old['sites'].items():
            if h not in retried:data['sites'][h]=s
        data['history'][0]['found']=sum(bool(s[1]) for s in data['sites'].values())
    data['directoryFinished']=old.get('directoryFinished',old['finished']) if partial else data['finished']
    event=os.environ.get('GITHUB_EVENT_NAME','local')
    run=os.environ.get('GITHUB_RUN_ID','')
    data['run']={'event':event,'id':run,'scope':mode,'cron':os.environ.get('SCHEDULE_CRON','')}
    if not partial:
        recovered=sum(prev[0]!='read' and data['sites'][h][0]=='read' for h,prev in old.get('sites',{}).items() if h in data['sites'])
        lost=sum(prev[0]=='read' and data['sites'][h][0]!='read' for h,prev in old.get('sites',{}).items() if h in data['sites'])
        data['comparison']=dict(previous=old.get('directoryFinished',old.get('finished','')),recovered=recovered,newlyUnavailable=lost)
    if 'scheduled' in old:data['scheduled']=old['scheduled']
    if event=='schedule' and not partial and run.isdigit():
        data['scheduled']={'id':run,'date':DAY,'cron':data['run']['cron']}
    return data

def validate(data):
    expected=source_list(data)
    assert set(expected)==set(data['sites'])
    assert Counter(x[0] for x in data['sites'].values())==data['stats']
    assert data['stats'].get('read',0)>0
    assert len(data['health'])==len(FEEDS)
    assert [x['name'] for x in data['health']]==[f[0]+' · '+f[1] for f in FEEDS]
    for row in data['health']:
        assert row['mode'] in ('listing','reference','unavailable')
        assert permitted(row['url']) and all(permitted(a['url']) for a in row['attempts'])
        if row.get('alternate'):assert permitted(row['alternate']['url'])
    history=data['history'][0]
    assert history['visited']==len(expected) and history['read']==data['stats']['read']
    assert history['found']==sum(bool(s[1]) for s in data['sites'].values())
    assert history['checked']==[x['name'] for x in data['health'] if x['mode']=='listing']
    assert history['failed']==[x['name'] for x in data['health'] if x['mode']!='listing']
    assert len({x['id'] for x in data['items']})==len(data['items'])
    for item in data['items']:
        assert permitted(item['url']) and title_ok(item['title'])
        if item.get('source'):assert permitted(item['source'])

def publish(data):
    validate(data)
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
    final=final.replace("+' IST</div><div class=\"totals\">", "+'</div><div class=\"totals\">")
    final=final.replace("e(x.name)+'</span>", "e(x.name)+(x.scope?' · '+e(x.scope):'')+'</span>")
    final=final.replace("x.attempts.map(a=>", "(x.alternate?'<p>'+L('Alternate collection only','वैकल्पिक संग्रह')+' · '+ext(x.alternate.url,x.alternate.name)+' ('+N(x.alternate.seen)+')</p>'+(x.alternate.titles||[]).map(t=>'<p>• '+e(t)+'</p>').join(''):'')+x.attempts.map(a=>")
    final=final.replace("+'</div><div class=\"totals\">", "+'</div>'+runInfo()+'<div class=\"totals\">")
    final=final.replace('function monitor(){','''function runInfo(){
 const r=DAILY.run;
 if(!r||!/^\\d+$/.test(r.id))return '';
 const msg=r.event==='schedule'?L('Scheduled','निर्धारित'):r.event==='workflow_dispatch'?L('Manual','मैनुअल'):L('Push','पुश');
 return '<p>'+msg+' · '+e(r.scope)+' · '+e(ist(DAILY.finished))+' · <a target="_blank" rel="noopener noreferrer" href="https://github.com/amitsharma-123/india-evidence-library/actions/runs/'+r.id+'">GitHub #'+r.id+'</a></p>';
}
function monitor(){''')
    (out/'index.html').write_text(final,encoding='utf8')
    (out/'updates.json').write_text(js(data),encoding='utf8')
    (out/'coverage.json').write_text(js({k:data[k] for k in ['started','finished','stats','health','history','run','directoryFinished','scheduled','comparison'] if k in data}),encoding='utf8')
    PRIOR.write_text(json.dumps(data,ensure_ascii=False,indent=1)+'\n',encoding='utf8')
def tests():
    assert len(BASE['directory']['list'])>=3254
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

def regression():
    from unittest.mock import patch
    def reject(fn):
        try:fn()
        except (Skip,ValueError,AssertionError):return
        raise AssertionError('Unexpected success')
    assert not permitted('https://foo.gov.in.evil.net/') and not permitted('https://uidai.gov.in/%252flogin')
    assert not resolve('https://www.sci.gov.in/','//unrelated.gov.in/file.pdf')
    assert resolve('https://www.indiacode.nic.in/','https://indiacode.gov.in/')=='https://indiacode.gov.in/'
    assert sensitive('List of beneficiaries whose Aadhaar details are missing')
    for ip in ('127.0.0.1','10.0.0.2','169.254.169.254','224.0.0.1'):
        with patch.object(socket,'getaddrinfo',return_value=[(0,0,0,0,(ip,443))]):reject(lambda:address('uidai.gov.in'))
    reject(lambda:parse_home('https://uidai.gov.in/','<html>Login</html>'))
    reject(lambda:listing('pib','https://pib.gov.in/','<rss><channel></channel></rss>'))
    reject(lambda:listing('dopt','https://dopt.gov.in/','<html><script>Title: Sample</script></html>'))
    reject(lambda:listing('court','https://www.sci.gov.in/','<title>Access denied</title>'))
    m=listing('dopt','https://doptcirculars.nic.in/HindiCircular.aspx?Circular=O','<tr><td>15/06/2024</td><td>AEBAS instructions</td><td><a href="https://documents.doptcirculars.nic.in/D2/file.pdf">PDF</a></td></tr>')
    assert m[1]==1 and m[2][0][2]=='2024-06-15'
    with patch(__name__+'.load',side_effect=Skip('HTTP 403')):
        bad,_=check_feed(FEEDS[0])
        assert bad['mode']=='unavailable' and bad['seen']==0 and not bad.get('alternate')
    with patch(__name__+'.load',side_effect=[Skip('HTTP 403'),('https://uidai.gov.in/en/acts','<p>Aadhaar Act legal material | English</p><div>Uploaded On</div><span>23-12-2026</span>')]):
        alt,_=check_feed(FEEDS[2])
        assert alt['mode']=='unavailable' and alt['alternate']['seen']==1
    with patch(__name__+'.load',return_value=('https://indiacode.gov.in/','PDF')):
        assert check_feed(FEEDS[2])[0]['mode']=='reference'
    with patch(__name__+'.scan_home',side_effect=[('timeout',[],''),('read',[],'https://uidai.gov.in/')]) as check,patch.object(time,'sleep'):
        assert collect(['uidai.gov.in'],1)['uidai.gov.in'][0]=='read' and check.call_count==2
    assert listing('dopt',FEEDS[5][3][0],'<h1>Orders and Notices</h1><span>Title: DoPT update</span><p>Published Date: 12.06.2026</p>')[1]==1
    reject(lambda:dopt_render('https://example.com/'))
    for code in (401,429,503):
        robots.clear()
        with patch(__name__+'.request',return_value=(code,'','')) as fetch:
            assert scan_home('uidai.gov.in',True)[0]!='read' and fetch.call_count==1
    robots.clear()
    demo='<html><title>Information</title>Official portal <p>New announcements</p> <a href="/one">News</a><a href="/two">Notices</a></html>'
    with patch(__name__+'.request',side_effect=[(403,'',''),(200,'text/html',demo)]):
        assert scan_home('uidai.gov.in')[0]=='read'
    robots.clear()
    with patch(__name__+'.request',side_effect=[(403,'',''),(403,'','')]) as fetch:
        assert scan_home('uidai.gov.in',True)[0]=='HTTP 403' and fetch.call_count==2
    robots.clear()
    with patch(__name__+'.request',return_value=(200,'text/plain','User-agent: *\nDisallow: /')) as fetch:
        assert scan_home('uidai.gov.in',True)[0]=='robots exclusion' and fetch.call_count==1
    robots.clear()
    baseline=read()
    if baseline.get('version')==2:
        validate(baseline)
        reject(lambda:validate(dict(baseline,stats={'read':3257})))
        reject(lambda:validate(dict(baseline,sites={})))
        homes={h:(r[0],[],'') for h,r in baseline['sites'].items()}
        reject(lambda:build(baseline,homes,[(dict(name=o+' · '+c,mode='unavailable'),[]) for o,c,*_ in FEEDS],now()))
    print('Regression checks passed: hosts, private data, status, retries, rollback, coverage')
if __name__=='__main__':
    a=argparse.ArgumentParser()
    for arg in ('test','feeds','retry','build','merge'):a.add_argument('--'+arg,action='store_true')
    a.add_argument('--shard',type=int)
    args=a.parse_args()
    tests()
    if args.test:regression()
    elif args.shard is not None:shard(read(),args.shard)
    else:
        data=read()
        if args.build and data.get('version')==2:
            if data.get('parser')!=4:data=refresh(data,'feeds')
        else:data=refresh(data,'merge' if args.merge else 'retry' if args.retry else 'feeds' if args.feeds else 'full')
        publish(data)
