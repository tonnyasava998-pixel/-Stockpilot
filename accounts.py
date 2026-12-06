"""Account administration helpers. Users are retained for historical attribution."""
import json
import re
import secrets
import time

ROLES = ('admin', 'owner', 'attendant')
PERMISSIONS = ('sell', 'add', 'edit', 'restock', 'reports', 'backup')
DEFAULTS = {'admin': (), 'owner': PERMISSIONS, 'attendant': ('sell',)}

def normalize(username):
    if not isinstance(username, str):
        raise ValueError('Invalid username.')
    username = username.strip().lower()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_.-]{2,39}', username):
        raise ValueError('Use 3–40 letters, numbers, dots, underscores or hyphens.')
    return username

def migrate(c):
    existing = {r['name'] for r in c.execute('PRAGMA table_info(users)')}
    for key, definition in [('role', "TEXT NOT NULL DEFAULT 'attendant'"), ('display_name', "TEXT NOT NULL DEFAULT ''"), ('active', 'INTEGER NOT NULL DEFAULT 1'), ('permissions', "TEXT NOT NULL DEFAULT '[\"sell\"]'"), ('must_change', 'INTEGER NOT NULL DEFAULT 0'), ('admin_locked', 'INTEGER NOT NULL DEFAULT 0')]:
        if key not in existing:
            c.execute(f'ALTER TABLE users ADD COLUMN {key} {definition}')
    if 'role' not in existing:
        c.execute("UPDATE users SET role='owner',permissions=? WHERE username='owner'", (json.dumps(DEFAULTS['owner']),))
    c.execute("UPDATE users SET display_name=username WHERE display_name=''")
    c.execute('''CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, actor TEXT NOT NULL, event TEXT NOT NULL, target TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)''')
    c.execute('''CREATE TABLE IF NOT EXISTS reset_requests(username TEXT PRIMARY KEY REFERENCES users(username), requested_at INTEGER NOT NULL)''')

def audit(c, actor, event, target):
    c.execute('INSERT INTO audit(actor,event,target) VALUES(?,?,?)',(actor,event,target))

def public(row):
    return {**{k:row[k] for k in ('username','role','display_name','active','must_change','admin_locked')}, 'permissions':json.loads(row['permissions'])}

def validate_password(p):
    if not isinstance(p,str) or not 12<=len(p)<=256:
        raise ValueError('Password must contain 12–256 characters.')

def allowed(actor, target):
    return actor['role']=='admin' or (actor['role']=='owner' and target['role']=='attendant')

def list_users(c, actor):
    if actor['role'] not in ('admin','owner'):
        raise PermissionError('User management is restricted.')
    rows=c.execute('SELECT * FROM users ORDER BY username').fetchall()
    requests={r['username'] for r in c.execute('SELECT username FROM reset_requests')}
    return [{**public(r), 'reset_requested':r['username'] in requests} for r in rows if allowed(actor,r)]

def manage(c, actor, action, b, password_hash):
    username=normalize(b.get('username'))
    if actor['role'] not in ('owner','admin'):
        raise PermissionError('User management is restricted.')
    if action=='create':
        role=b.get('role')
        if role not in ('owner','attendant') or (actor['role']=='owner' and role!='attendant'):
            raise PermissionError('Cannot create that role.')
        name=b.get('display_name')
        if not isinstance(name,str) or not name.strip() or len(name.strip())>100:
            raise ValueError('Enter a name of up to 100 characters.')
        if c.execute('SELECT 1 FROM users WHERE username=?',(username,)).fetchone():
            raise ValueError('Username already exists.')
        password=b.get('password'); validate_password(password); salt=secrets.token_hex(16)
        c.execute('INSERT INTO users(username,salt,password_hash,role,display_name,permissions,must_change) VALUES(?,?,?,?,?,?,1)',(username,salt,password_hash(password,salt),role,name.strip(),json.dumps(DEFAULTS[role])))
    else:
        target=c.execute('SELECT * FROM users WHERE username=?',(username,)).fetchone()
        if not target or not allowed(actor,target) or target['role']=='admin' or username==actor['username']:
            raise PermissionError('Cannot manage this account.')
        if action=='update':
            name=b.get('display_name'); active=b.get('active'); permissions=b.get('permissions')
            if not isinstance(name,str) or not name.strip() or len(name.strip())>100 or type(active) is not bool:
                raise ValueError('Invalid name or account status.')
            if not isinstance(permissions,list) or any(not isinstance(p,str) or p not in PERMISSIONS for p in permissions):
                raise ValueError('Invalid permissions.')
            if target['role']=='attendant' and any(p in ('backup','reports') for p in permissions):
                raise PermissionError('Business-wide reports and backup are restricted to owners.')
            if actor['role']=='owner':
                if sorted(set(permissions)) != sorted(json.loads(target['permissions'])):
                    raise PermissionError('Only system administrators can change permissions.')
                if target['admin_locked'] and active:
                    raise PermissionError('Administrator has locked this account.')
            lock = int(not active) if actor['role']=='admin' else target['admin_locked']
            c.execute('UPDATE users SET display_name=?,active=?,permissions=?,admin_locked=? WHERE username=?',(name.strip(),int(active),json.dumps(sorted(set(permissions))),lock,username))
        elif action=='reset':
            password=b.get('password'); validate_password(password); salt=secrets.token_hex(16)
            c.execute('UPDATE users SET salt=?,password_hash=?,must_change=1 WHERE username=?',(salt,password_hash(password,salt),username))
            c.execute('DELETE FROM reset_requests WHERE username=?',(username,))
            c.execute('DELETE FROM attempts WHERE username=?',(username,))
        else: raise ValueError('Unknown user action.')
        c.execute('DELETE FROM sessions WHERE username=?',(username,))
    audit(c,actor['username'],action,username)
