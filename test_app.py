"""Run with python -m unittest -v. Uses temporary databases only."""
import io
import json
import re
import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlencode
from wsgiref.util import setup_testing_defaults
import app
import inventory

class Client:
    def __init__(self): self.cookies={}
    def request(self,path,method='GET',body=None,custom=True):
        env={}; setup_testing_defaults(env); env.update(PATH_INFO=path,REQUEST_METHOD=method,HTTP_COOKIE='; '.join(k+'='+v for k,v in self.cookies.items()))
        if body is not None:
            is_json=path.startswith('/api/'); raw=(json.dumps(body) if is_json else urlencode(body)).encode(); env.update(CONTENT_LENGTH=str(len(raw)),CONTENT_TYPE='application/json' if is_json else 'application/x-www-form-urlencoded'); env['wsgi.input']=io.BytesIO(raw)
            if custom: env['HTTP_X_STOCKPILOT']='1'
        def start(status,headers):
            self.status=int(status.split()[0]); self.headers=headers
            for k,v in headers:
                if k.lower()=='set-cookie':
                    key,val=v.split(';')[0].split('=',1); self.cookies[key]=val
        self.body=b''.join(app.application(env,start)); return self.status
    def login(self,user,password='A-long-test-password!'):
        self.request('/login'); return self.request('/login','POST',{'username':user,'password':password,'csrf':self.cookies['sp_login']})
    def state(self):
        assert self.request('/api/state')==200; return json.loads(self.body)

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); old=(inventory.DB,app.AUTH_DB); self.addCleanup(self.restore,old); inventory.DB=Path(self.tmp.name)/'inventory.db'; app.AUTH_DB=Path(self.tmp.name)/'auth.db'; app.initialize(); app.set_password('owner','A-long-test-password!'); app.set_password('attendant','A-long-test-password!')
    def restore(self,old): inventory.DB,app.AUTH_DB=old
    def test_login_and_logout(self):
        c=Client(); self.assertEqual(c.request('/'),303); self.assertEqual(c.request('/api/state'),401); self.assertEqual(c.login('owner','bad'),401); self.assertEqual(c.login('owner'),303); self.assertEqual(c.request('/'),200); self.assertNotRegex(c.body.decode(),r'(?i)demo|prototype'); self.assertEqual(c.request('/api/logout','POST',{}),200); self.assertEqual(c.request('/api/state'),401)
    def test_shared_inventory_and_persistence(self):
        a,b=Client(),Client(); self.assertEqual(a.login('owner'),303); self.assertEqual(b.login('attendant'),303); p={'sku':'TEST-1','name':'Test item','category':'Test','price':2.50,'quantity':12,'reorder_level':2}; self.assertEqual(a.request('/api/add','POST',p),200); item=next(x for x in b.state()['products'] if x['sku']=='TEST-1'); self.assertEqual(b.request('/api/sell','POST',{'product_id':item['id'],'quantity':3}),200); app.initialize(); current=a.state(); self.assertEqual(next(x for x in current['products'] if x['id']==item['id'])['quantity'],9); self.assertEqual(current['sales'][0]['quantity'],3); self.assertEqual(current['sales'][0]['unit_price'],2.5)
    def test_overselling_and_roles(self):
        a,b=Client(),Client(); a.login('owner'); b.login('attendant'); self.assertEqual(b.request('/api/restock','POST',{'id':1,'quantity':2}),403); self.assertEqual(b.request('/api/backup'),403); before=a.state(); self.assertEqual(b.request('/api/sell','POST',{'product_id':1,'quantity':10000}),400); self.assertEqual(a.state(),before); self.assertEqual(a.request('/api/restock','POST',{'id':1,'quantity':5}),200); self.assertEqual(a.state()['products'][0]['quantity'],29)
    def test_edit_preserves_stock_and_validation(self):
        c=Client(); c.login('owner'); p=c.state()['products'][0]; self.assertEqual(c.request('/api/edit','POST',{**p,'name':'New name','quantity':999}),200); self.assertEqual(c.state()['products'][0]['quantity'],24); self.assertEqual(c.request('/api/add','POST',p),400); self.assertEqual(c.request('/api/restock','POST',{'id':1,'quantity':-5}),400); self.assertEqual(c.request('/api/restock','POST',{'id':1,'quantity':1},custom=False),403)
    def test_backup(self):
        c=Client(); c.login('owner'); self.assertEqual(c.request('/api/backup'),200); f=Path(self.tmp.name)/'backup.db'; f.write_bytes(c.body)
        with closing(sqlite3.connect(f)) as db:
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok'); self.assertEqual(db.execute('SELECT COUNT(*) FROM products').fetchone()[0],5); self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(),[]); self.assertFalse(db.execute("SELECT 1 FROM sqlite_master WHERE name='users'").fetchone())
    def test_csrf_and_password_reset(self):
        c=Client(); c.request('/login'); self.assertEqual(c.request('/login','POST',{'username':'owner','password':'A-long-test-password!','csrf':'wrong'}),400); c.login('owner'); app.set_password('owner','Another-long-password!'); self.assertEqual(c.request('/api/state'),401); self.assertEqual(c.login('owner','Another-long-password!'),303)
    def test_login_rate_limit(self):
        c=Client()
        for _ in range(5): self.assertEqual(c.login('owner','wrong'),401)
        self.assertEqual(c.login('owner'),401)

if __name__=='__main__': unittest.main()
