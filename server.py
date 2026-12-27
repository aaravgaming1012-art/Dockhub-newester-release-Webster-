import base64,hashlib,json,os,re,secrets,sqlite3,sys,threading,time
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
ROOT=os.path.dirname(os.path.abspath(__file__))
DEV=os.getenv('DEV')=='1'; PROXY=os.getenv('TRUST_PROXY')=='1'
db=sqlite3.connect(os.getenv('DB_PATH',ROOT+'/dockhub.db'),check_same_thread=False)
db.row_factory=sqlite3.Row
db.executescript('''PRAGMA journal_mode=WAL;PRAGMA foreign_keys=ON;
create table if not exists users(id integer primary key,name text,email text unique,salt blob,hash blob,role text,approved int default 0);
create table if not exists sessions(token text primary key,uid int references users on delete cascade,exp int);
create table if not exists ships(id integer primary key,owner int references users on delete cascade,name text,unique(owner,name));
create table if not exists bookings(id integer primary key autoincrement,userId int references users on delete cascade,user text,shipId int,ship text,"from" text,port text,size text,q int,cost real,at int,status text);''')
PORTS={'Singapore':900,'Dubai':1100,'New York':1500,'Hamburg':1300}
lock=threading.Lock(); hits={}
class Err(Exception):
    def __init__(s,m,code=400): super().__init__(m); s.code=code
def one(q,*a): return db.execute(q,a).fetchone()
def all_(q,*a): return [dict(r) for r in db.execute(q,a)]
def run(q,*a): return db.execute(q,a)
def pw(p,salt): return hashlib.scrypt(p.encode(),salt=salt,n=2**14,r=8,p=1)
def check(u,p): return secrets.compare_digest(pw(p,u['salt']),u['hash'])
def limit(key,n,secs):
    now=time.time()
    if len(hits)>10000: hits.clear()
    hits[key]=[t for t in hits.get(key,[]) if now-t<secs]+[now]
    if len(hits[key])>n: raise Err('Too many tries. Wait a while and try again.',429)
def text(d,k,max_=200):
    v=d.get(k,'')
    if not isinstance(v,str) or len(v)>max_: raise Err('That input isn’t valid.')
    return v
def session(uid):
    t=secrets.token_urlsafe(32)
    run('delete from sessions where exp<?',time.time())
    run('insert into sessions values(?,?,?)',hashlib.sha256(t.encode()).hexdigest(),uid,int(time.time())+604800)
    return t
def api(path,d,token,ip):
    if path=='signup':
        limit(('signup',ip),5,3600)
        name=text(d,'name',30).strip(); email=text(d,'email').strip().lower(); p=text(d,'password')
        if not name: raise Err('Type your name.')
        if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',email): raise Err('Enter a valid email.')
        if len(p)<8 or not re.search(r'[^\W\d_]',p) or not re.search(r'\d',p): raise Err('Use at least 8 characters, with a letter and a number.')
        if p!=d.get('confirm'): raise Err('Passwords don’t match.')
        if d.get('adult')!='on': raise Err('You must be 18 or older to sign up.')
        if d.get('role') not in ('customer','owner'): raise Err('Choose a role.')
        if one('select 1 from users where email=?',email): raise Err('Could not create that account. Try signing in.')
        salt=os.urandom(16)
        cur=run('insert into users(name,email,salt,hash,role) values(?,?,?,?,?)',name,email,salt,pw(p,salt),d['role'])
        return {},session(cur.lastrowid)
    if path=='login':
        email=text(d,'email').strip().lower(); p=text(d,'password')
        limit(('ip',ip),30,900); limit(('login',ip,email),5,60)
        u=one('select * from users where email=?',email)
        if not u or not check(u,p): raise Err('Wrong email or password.')
        return {},session(u['id'])
    h=hashlib.sha256(token.encode()).hexdigest()
    u=one('select users.* from users join sessions on uid=users.id where token=? and exp>?',h,time.time())
    if not u: raise Err('Please sign in.',401)
    uid=u['id']; owner=u['role']=='owner'
    mine='shipId in (select id from ships where owner=?)' if owner else 'userId=?'
    if path=='state':
        ships=all_('select id,name from ships where owner=?',uid) if owner else all_('select ships.id,ships.name from ships join users on users.id=owner where approved=1')
        return {'user':u['name'],'role':u['role'],'approved':u['approved'],'ships':ships,'list':all_(f'select * from bookings where {mine} order by id desc limit 200',uid)},None
    if path=='logout':
        run('delete from sessions where token=?',h); return {},''
    limit(('write',uid),60,60)
    if path=='ship' and owner:
        n=text(d,'n',30).strip()
        if not n: raise Err('Type a ship name.')
        if one('select count(*) from ships where owner=?',uid)[0]>=20: raise Err('You can add up to 20 ships.')
        if one('select 1 from ships where owner=? and name=?',uid,n): raise Err('You already added that ship.')
        run('insert into ships(owner,name) values(?,?)',uid,n)
    elif path=='book' and not owner:
        q=d.get('q'); src=text(d,'from'); port=text(d,'port'); size=d.get('size')
        sh=one('select ships.* from ships join users on users.id=owner where ships.id=? and approved=1',int(d.get('ship',0)))
        if not sh: raise Err('Choose a ship.')
        if type(q)!=int or not 1<=q<=50: raise Err('Quantity must be a whole number from 1 to 50.')
        if src not in PORTS or port not in PORTS or size not in ('20ft','40ft'): raise Err('That booking isn’t valid.')
        if src==port: raise Err('Choose two different ports.')
        if one("select count(*) from bookings where userId=? and status='Pending'",uid)[0]>=20: raise Err('You have too many pending requests.')
        run('insert into bookings(userId,user,shipId,ship,"from",port,size,q,cost,at,status) values(?,?,?,?,?,?,?,?,?,?,?)',uid,u['name'],sh['id'],sh['name'],src,port,size,q,PORTS[port]*(1.7 if size=='40ft' else 1)*q,int(time.time()*1000),'Pending')
    elif path=='status':
        b=one(f'select * from bookings where id=? and {mine}',int(d.get('id',0)),uid)
        ok={'Pending':['Accepted','Declined'],'Accepted':['At sea'],'At sea':['Delivered']} if owner else {'Pending':['Cancelled']}
        if not b or d.get('status') not in ok.get(b['status'],[]): raise Err('That booking already changed.')
        run('update bookings set status=? where id=?',d['status'],b['id'])
    elif path=='delete':
        limit(('delete',uid),5,900)
        if not check(u,text(d,'password')): raise Err('Wrong password.')
        if one(f"select 1 from bookings where {mine} and status in ('Accepted','At sea')",uid): raise Err('Finish your accepted and at-sea bookings first.')
        if owner: run(f"update bookings set status='Declined' where {mine} and status='Pending'",uid)
        run('delete from users where id=?',uid); return {},''
    else: raise Err('Not allowed.',403)
    return {},None
PAGE=open(ROOT+'/public/index.html','rb').read()
SHA=base64.b64encode(hashlib.sha256(re.search(rb'<script>(.*?)</script>',PAGE,re.S)[1]).digest()).decode()
CSP=f"default-src 'none'; script-src 'sha256-{SHA}'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
class H(BaseHTTPRequestHandler):
    timeout=15
    def send(s,code,body,kind,cookie=None):
        s.send_response(code)
        for k,v in [('Content-Type',kind),('Content-Length',str(len(body))),('Content-Security-Policy',CSP),('X-Content-Type-Options','nosniff'),('Referrer-Policy','same-origin'),('Cache-Control','no-store'),('Strict-Transport-Security','max-age=31536000')]: s.send_header(k,v)
        if cookie is not None: s.send_header('Set-Cookie',f"s={cookie}; Path=/; HttpOnly; SameSite=Strict; Max-Age={604800 if cookie else 0}"+('' if DEV else '; Secure'))
        s.end_headers(); s.wfile.write(body)
    def do_GET(s):
        if s.path.split('?')[0]=='/': s.send(200,PAGE,'text/html; charset=utf-8')
        else: s.send(404,b'Not found','text/plain')
    def do_POST(s):
        code,cookie=200,None
        try:
            n=int(s.headers.get('Content-Length',0))
            if not 0<=n<=4096 or s.headers.get('Content-Type')!='application/json': raise Err('Bad request.')
            d=json.loads(s.rfile.read(n) or b'{}')
            m=re.search(r'(?:^|; )s=([\w-]+)',s.headers.get('Cookie',''))
            ip=s.headers.get('X-Forwarded-For','').split(',')[-1].strip() if PROXY else ''
            with lock, db: out,cookie=api(s.path.removeprefix('/api/'),d,m[1] if m else '',ip or s.client_address[0])
        except Err as e: code,out=e.code,{'error':str(e)}
        except (ValueError,TypeError,AttributeError,OverflowError): code,out=400,{'error':'Bad request.'}
        s.send(code,json.dumps(out).encode(),'application/json',cookie)
if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='approve':
        with db: print('Approved' if run("update users set approved=1 where email=? and role='owner'",sys.argv[2].lower()).rowcount else 'No ship owner with that email')
    else: ThreadingHTTPServer(('0.0.0.0',int(os.getenv('PORT',8000))),H).serve_forever()
