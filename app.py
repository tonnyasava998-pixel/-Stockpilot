"""StockPilot web application, using Python WSGI and SQLite.
AI-assisted adaptation of the existing capstone source; no browser-only storage.
"""
import argparse
import getpass
import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from http.cookies import SimpleCookie, CookieError
from pathlib import Path
from urllib.parse import parse_qs
from socketserver import ThreadingMixIn
from wsgiref.simple_server import make_server, WSGIServer


class LocalServer(ThreadingMixIn, WSGIServer):
    """Allow simultaneous browser requests during local development."""
    daemon_threads = True
import inventory
import accounts

ROOT = Path(__file__).resolve().parent
AUTH_DB = Path(os.environ.get('STOCKPILOT_AUTH_DB', ROOT / 'data' / 'accounts.db'))
SECURE = os.environ.get('STOCKPILOT_HTTPS', '0') == '1'
ROLES = accounts.ROLES
SESSION_SECONDS = 8 * 3600

@contextmanager
def auth_db():
    AUTH_DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(AUTH_DB, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    try:
        with c:
            yield c
    finally:
        c.close()


def initialize():
    inventory.initialize()
    with auth_db() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, salt TEXT NOT NULL, password_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, username TEXT NOT NULL REFERENCES users(username), expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS attempts(username TEXT PRIMARY KEY, count INTEGER NOT NULL, expires INTEGER NOT NULL);''')
        c.execute('BEGIN IMMEDIATE')
        accounts.migrate(c)


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), 600000).hex()


def set_password(username, password):
    username=accounts.normalize(username)
    accounts.validate_password(password)
    salt = secrets.token_hex(16)
    digest = password_hash(password, salt)
    with auth_db() as c:
        user=c.execute('SELECT username FROM users WHERE username=?',(username,)).fetchone()
        if not user and username not in ROLES:
            raise ValueError('Account does not exist.')
        if user:
            c.execute('UPDATE users SET salt=?,password_hash=?,must_change=0 WHERE username=?',(salt,digest,username))
        else:
            c.execute('INSERT INTO users(username,salt,password_hash,role,display_name,permissions) VALUES(?,?,?,?,?,?)',(username,salt,digest,username,username,json.dumps(accounts.DEFAULTS[username])))
        c.execute('DELETE FROM sessions WHERE username=?',(username,))
        c.execute('DELETE FROM attempts WHERE username=?',(username,))
        c.execute('DELETE FROM reset_requests WHERE username=?',(username,))
        accounts.audit(c,'console','password configured',username)


def sign_in(username, password):
    try: username=accounts.normalize(username)
    except ValueError: return None
    if len(password)>256: return None
    now=int(time.time())
    with auth_db() as c:
        c.execute('BEGIN IMMEDIATE')
        c.execute('DELETE FROM attempts WHERE expires<=?',(now,))
        c.execute('DELETE FROM sessions WHERE expires<=?',(now,))
        attempt=c.execute('SELECT count FROM attempts WHERE username=?',(username,)).fetchone()
        if attempt and attempt['count']>=5:
            return None
        user=c.execute('SELECT * FROM users WHERE username=?',(username,)).fetchone()
        digest=password_hash(password,user['salt'] if user else '00'*16)
        if not user or not user['active'] or not hmac.compare_digest(digest,user['password_hash']):
            c.execute('INSERT INTO attempts VALUES(?,1,?) ON CONFLICT(username) DO UPDATE SET count=count+1',(username,now+120))
            if user: accounts.audit(c,username,'failed login',username)
            return None
        c.execute('DELETE FROM attempts WHERE username=?',(username,))
        token=secrets.token_urlsafe(32)
        c.execute('INSERT INTO sessions VALUES(?,?,?)',(token_digest(token),username,now+SESSION_SECONDS))
        accounts.audit(c,username,'login',username)
        return token


def token_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def cookies(env):
    jar=SimpleCookie()
    try:
        jar.load(env.get('HTTP_COOKIE',''))
    except CookieError:
        return {}
    return {k:v.value for k,v in jar.items()}


def current_user(token):
    if not token or len(token)>128:
        return None
    with auth_db() as c:
        row=c.execute('SELECT u.* FROM sessions s JOIN users u ON u.username=s.username WHERE s.token=? AND s.expires>? AND u.active=1',(token_digest(token),int(time.time()))).fetchone()
        return accounts.public(row) if row else None


def cookie(name,value,age):
    return ('Set-Cookie',f'{name}={value}; Path=/; Max-Age={age}; HttpOnly; SameSite=Lax'+('; Secure' if SECURE else ''))


def respond(start, body, status='200 OK', mime='text/html; charset=utf-8', extra=()):
    if isinstance(body,str): body=body.encode()
    headers=[('Content-Type',mime),('Content-Length',str(len(body))),('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('X-Frame-Options','DENY'),('Referrer-Policy','same-origin'),('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")]
    start(status,headers+list(extra))
    return [body]


def json_response(start,obj,status='200 OK'):
    return respond(start,json.dumps(obj),status,'application/json; charset=utf-8')


def redirect(start, url, extra=()):
    return respond(start,'','303 See Other',extra=[('Location',url),*extra])


def login_page(start,error='',status='200 OK'):
    csrf=secrets.token_urlsafe(32)
    message=f'<p class="error" role="alert">{html.escape(error)}</p>' if error else ''
    return respond(start,f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in | StockPilot</title><link rel="stylesheet" href="/style.css"></head><body><div class="login-shell"><section class="login-box"><div class="brand"><span class="mark">SP</span><div><strong>StockPilot</strong><small>Riverside Essentials</small></div></div><h1>Welcome back</h1><p class="sub">Sign in to manage your inventory and sales.</p>{message}<form method="post" action="/login"><input type="hidden" name="csrf" value="{csrf}"><label>Username<input name="username" autocomplete="username" maxlength="40" required></label><label>Password<input name="password" type="password" autocomplete="current-password" maxlength="256" required></label><button>Sign in</button></form><p><a href="/forgot">Forgot password?</a></p></section></div></body></html>''',status,extra=[cookie('sp_login',csrf,600)])


def forgot_page(start, message=''):
    csrf=secrets.token_urlsafe(32)
    return respond(start,f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/style.css"><title>Password recovery</title><body><div class="login-shell"><section class="login-box"><h1>Forgot password?</h1><p>Request a reset from your store owner or system administrator. They will verify your identity before issuing a temporary password.</p><p role="status">{html.escape(message)}</p><form method="post" action="/forgot"><input type="hidden" name="csrf" value="{csrf}"><label>Username<input name="username" maxlength="40" required></label><button>Request reset</button></form><p><a href="/login">Back to sign in</a></p></section></div></body></html>''',extra=[cookie('sp_login',csrf,600)])

def read_body(env):
    size=int(env.get('CONTENT_LENGTH') or 0)
    if not 0<size<=16384: raise ValueError('Invalid request size.')
    return env['wsgi.input'].read(size).decode('utf-8')


def application(env,start):
    path=env.get('PATH_INFO','/')
    method=env.get('REQUEST_METHOD','GET')
    jar=cookies(env); token=jar.get('sp_session','')
    # Browsers may request a favicon while the login form is open.
    # Do not redirect that request to /login and overwrite the CSRF cookie.
    if path=='/favicon.ico' and method=='GET':
        return respond(start,b'','204 No Content','image/x-icon')
    if path=='/health' and method=='GET':
        return json_response(start,{'status':'ok'})
    if path in ('/style.css','/app.js') and method=='GET':
        return respond(start,(ROOT/'static'/path[1:]).read_bytes(),mime='text/css; charset=utf-8' if path.endswith('css') else 'text/javascript; charset=utf-8')
    if path=='/forgot':
        if method=='GET': return forgot_page(start)
        if method=='POST':
            try:
                if env.get('CONTENT_TYPE','').split(';')[0]!='application/x-www-form-urlencoded': raise ValueError()
                form=parse_qs(read_body(env)); csrf=form.get('csrf',[''])[0]
                if not csrf or not hmac.compare_digest(csrf,jar.get('sp_login','')): raise ValueError()
                username=accounts.normalize(form.get('username',[''])[0])
                with auth_db() as c:
                    c.execute('BEGIN IMMEDIATE')
                    if c.execute('SELECT 1 FROM users WHERE username=? AND active=1',(username,)).fetchone():
                        c.execute('INSERT OR IGNORE INTO reset_requests VALUES(?,?)',(username,int(time.time())))
            except (ValueError,UnicodeError): pass
            return forgot_page(start,'If this account is eligible, a reset request has been sent to the support team. Contact them to verify your identity.')
    if path=='/login':
        if method=='GET':
            return redirect(start,'/') if current_user(token) else login_page(start)
        if method=='POST':
            try:
                if env.get('CONTENT_TYPE','').split(';')[0]!='application/x-www-form-urlencoded': raise ValueError()
                data=parse_qs(read_body(env)); csrf=data.get('csrf',[''])[0]
                if not csrf or not hmac.compare_digest(csrf,jar.get('sp_login','')): raise ValueError()
                new=sign_in(data.get('username',[''])[0].strip().lower(),data.get('password',[''])[0])
                if new:
                    return redirect(start,'/',[cookie('sp_session',new,SESSION_SECONDS),cookie('sp_login','',0)])
                return login_page(start,'Sign-in failed. Check your credentials or retry in two minutes.','401 Unauthorized')
            except (ValueError,UnicodeError,TypeError):
                return login_page(start,'Invalid sign-in request. Please try again.','400 Bad Request')
    # Unknown paths must not redirect to login or issue a new login cookie.
    if path!='/' and not path.startswith('/api/'):
        return json_response(start,{'error':'Not found.'},'404 Not Found')
    user=current_user(token)
    if not user:
        return json_response(start,{'error':'Sign in required.'},'401 Unauthorized') if path.startswith('/api/') else redirect(start,'/login')
    role=user['role']; username=user['username']; permissions=user['permissions']
    if path=='/' and method=='GET':
        return respond(start,(ROOT/'static/index.html').read_bytes())
    if path=='/api/state' and method=='GET':
        result={'products':[],'sales':[],'role':role} if role=='admin' or user['must_change'] else inventory.state(role,username,'reports' in permissions)
        result['user']=user
        return json_response(start,result)
    if user['must_change'] and path not in ('/api/change-password','/api/logout'):
        return json_response(start,{'error':'Change your temporary password first.'},'403 Forbidden')
    if path=='/api/users' and method=='GET':
        try:
            with auth_db() as c: return json_response(start,accounts.list_users(c,user))
        except PermissionError as e: return json_response(start,{'error':str(e)},'403 Forbidden')
    if path=='/api/audit' and method=='GET':
        if role!='admin': return json_response(start,{'error':'Administrator access required.'},'403 Forbidden')
        with auth_db() as c: return json_response(start,[dict(r) for r in c.execute('SELECT * FROM audit ORDER BY id DESC LIMIT 200')])
    if path=='/api/backup' and method=='GET':
        if role!='owner' or 'backup' not in permissions: return json_response(start,{'error':'Backup access required.'},'403 Forbidden')
        return respond(start,inventory.backup_bytes(),mime='application/octet-stream',extra=[('Content-Disposition','attachment; filename="stockpilot-backup.db"')])
    if path.startswith('/api/') and method=='POST':
        if env.get('HTTP_X_STOCKPILOT')!='1' or env.get('CONTENT_TYPE','').split(';')[0]!='application/json':
            return json_response(start,{'error':'Invalid request format.'},'403 Forbidden')
        try:
            data=json.loads(read_body(env))
            if not isinstance(data,dict): raise ValueError('Invalid request body.')
            if path=='/api/logout':
                with auth_db() as c: c.execute('DELETE FROM sessions WHERE token=?',(token_digest(token),))
                return respond(start,'{"ok":true}',mime='application/json',extra=[cookie('sp_session','',0)])
            if path=='/api/change-password':
                old=data.get('current_password'); new=data.get('password'); accounts.validate_password(new)
                if not isinstance(old,str) or len(old)>256 or old==new: raise ValueError('Enter your current password and a different new password.')
                with auth_db() as c:
                    c.execute('BEGIN IMMEDIATE')
                    row=c.execute('SELECT * FROM users WHERE username=?',(username,)).fetchone()
                    if not hmac.compare_digest(password_hash(old,row['salt']),row['password_hash']): raise ValueError('Current password is incorrect.')
                    salt=secrets.token_hex(16)
                    c.execute('UPDATE users SET salt=?,password_hash=?,must_change=0 WHERE username=?',(salt,password_hash(new,salt),username))
                    c.execute('DELETE FROM sessions WHERE username=?',(username,)); c.execute('DELETE FROM reset_requests WHERE username=?',(username,)); accounts.audit(c,username,'password changed',username)
                return respond(start,'{"ok":true}',mime='application/json',extra=[cookie('sp_session','',0)])
            if path in ('/api/users/create','/api/users/update','/api/users/reset'):
                with auth_db() as c:
                    c.execute('BEGIN IMMEDIATE'); accounts.manage(c,user,path.rsplit('/',1)[1],data,password_hash)
            else:
                action=path[5:]
                if role=='admin' or action not in permissions: raise PermissionError('This action is not permitted for your account.')
                inventory.mutate(action,data,'owner',username,user['display_name'])
            return json_response(start,{'ok':True})
        except PermissionError as e: return json_response(start,{'error':str(e)},'403 Forbidden')
        except (ValueError,UnicodeError,TypeError) as e: return json_response(start,{'error':str(e)},'400 Bad Request')
        except sqlite3.IntegrityError: return json_response(start,{'error':'Data violates a database constraint.'},'400 Bad Request')
        except sqlite3.Error: return json_response(start,{'error':'Database temporarily unavailable.'},'503 Service Unavailable')
    return json_response(start,{'error':'Not found.'},'404 Not Found')


def main():
    parser=argparse.ArgumentParser(); parser.add_argument('command',nargs='?',default='serve',choices=['serve','setup','password']); parser.add_argument('username',nargs='?')
    args=parser.parse_args(); initialize()
    if args.command in ('setup','password'):
        for user in ('admin','owner','attendant') if args.command=='setup' else (args.username,):
            if user is None: parser.error('Specify an account username.')
            while True:
                p=getpass.getpass(f'New password for {user} (12+ characters): ')
                if p!=getpass.getpass('Confirm password: '): print('Passwords do not match.'); continue
                try: set_password(user,p); break
                except ValueError as e: print(e)
        print('Accounts configured.'); return
    print('StockPilot: http://127.0.0.1:8000'); make_server('127.0.0.1',8000,application,server_class=LocalServer).serve_forever()

if __name__=='__main__': main()
