"""Additional isolated integration and migration tests for StockPilot 2.0."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
import app
import inventory
from test_app import Client

P='A-long-test-password!'
NEW='New-employee-password!'

class VersionTwo(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        old=(app.AUTH_DB,inventory.DB); self.addCleanup(self.restore,old)
        app.AUTH_DB=Path(self.tmp.name)/'accounts.db'; inventory.DB=Path(self.tmp.name)/'inventory.db'
        app.initialize()
        for u in ('admin','owner','attendant'): app.set_password(u,P)
        self.admin=Client(); self.owner=Client(); self.att=Client()
        for c,u in ((self.admin,'admin'),(self.owner,'owner'),(self.att,'attendant')): self.assertEqual(c.login(u),303)
    def restore(self,old): app.AUTH_DB,inventory.DB=old
    def create(self):
        self.assertEqual(self.owner.request('/api/users/create','POST',{'username':'clerk01','display_name':'Clerk One','role':'attendant','password':P}),200)
        c=Client(); self.assertEqual(c.login('clerk01'),303); return c
    def change(self,c):
        self.assertEqual(c.request('/api/change-password','POST',{'current_password':P,'password':NEW}),200)
        self.assertEqual(c.request('/api/state'),401); self.assertEqual(c.login('clerk01',NEW),303)
    def test_account_creation_first_login(self):
        c=self.create(); self.assertTrue(c.state()['user']['must_change']); self.assertEqual(c.request('/api/sell','POST',{'product_id':1,'quantity':1}),403); self.change(c); self.assertFalse(c.state()['user']['must_change']); self.assertEqual(c.request('/api/sell','POST',{'product_id':1,'quantity':1}),200)
    def test_privilege_boundaries(self):
        self.assertEqual(self.att.request('/api/users'),403); self.assertEqual(self.owner.request('/api/audit'),403); self.assertEqual(self.admin.request('/api/sell','POST',{'product_id':1,'quantity':1}),403); self.assertEqual(self.admin.state()['products'],[])
        self.assertEqual(self.owner.request('/api/users/create','POST',{'username':'otherowner','display_name':'Other','role':'owner','password':P}),403)
        self.assertEqual(self.owner.request('/api/users/update','POST',{'username':'admin','display_name':'Changed','active':False,'permissions':[]}),403)
    def test_permissions_and_deactivation(self):
        b={'username':'attendant','display_name':'Attendant','active':True,'permissions':['sell','restock']}
        self.assertEqual(self.owner.request('/api/users/update','POST',b),403)
        self.assertEqual(self.admin.request('/api/users/update','POST',b),200); self.assertEqual(self.att.request('/api/state'),401); self.assertEqual(self.att.login('attendant'),303)
        self.assertEqual(self.att.request('/api/restock','POST',{'id':1,'quantity':1}),200)
        self.assertEqual(self.admin.request('/api/users/update','POST',{**b,'active':False}),200); self.assertEqual(self.att.request('/api/state'),401); self.assertEqual(self.att.login('attendant'),401)
        self.assertEqual(self.owner.request('/api/users/update','POST',b),403)
    def test_sales_identity_and_visibility(self):
        c=self.create(); self.change(c)
        self.assertEqual(c.request('/api/sell','POST',{'product_id':1,'quantity':2,'sold_by':'owner'}),200)
        self.assertEqual(self.att.request('/api/sell','POST',{'product_id':1,'quantity':3}),200)
        self.assertEqual(self.owner.request('/api/sell','POST',{'product_id':1,'quantity':1}),200)
        self.assertEqual({r['sold_by'] for r in self.owner.state()['sales']},{'clerk01','attendant','owner'})
        self.assertEqual([r['sold_by'] for r in c.state()['sales']],['clerk01']); self.assertEqual([r['sold_by'] for r in self.att.state()['sales']],['attendant'])
        self.assertEqual(self.owner.state()['products'][0]['quantity'],18)
    def test_reset_request_and_password(self):
        c=Client(); c.request('/forgot'); self.assertEqual(c.request('/forgot','POST',{'username':'attendant','csrf':c.cookies['sp_login']}),200)
        self.owner.request('/api/users'); self.assertTrue(next(r for r in json.loads(self.owner.body) if r['username']=='attendant')['reset_requested'])
        self.assertEqual(self.owner.request('/api/users/reset','POST',{'username':'attendant','password':NEW}),200); self.assertEqual(self.att.request('/api/state'),401); self.assertEqual(self.att.login('attendant',NEW),303); self.assertTrue(self.att.state()['user']['must_change'])
        self.assertEqual(self.admin.request('/api/audit'),200); self.assertTrue(any(r['event']=='reset' for r in json.loads(self.admin.body)))
    def test_legacy_migration(self):
        # Build version-one schemas with synthetic data; never modify a real database.
        app.AUTH_DB=Path(self.tmp.name)/'old-auth.db'; inventory.DB=Path(self.tmp.name)/'old-inventory.db'
        salt='01'*16
        with closing(sqlite3.connect(app.AUTH_DB)) as c:
            c.execute('CREATE TABLE users(username TEXT PRIMARY KEY,salt TEXT NOT NULL,password_hash TEXT NOT NULL)'); c.execute('INSERT INTO users VALUES(?,?,?)',('owner',salt,app.password_hash(P,salt))); c.commit()
        with closing(sqlite3.connect(inventory.DB)) as c:
            c.executescript('CREATE TABLE products(id INTEGER PRIMARY KEY, sku TEXT UNIQUE NOT NULL,name TEXT NOT NULL,category TEXT NOT NULL,price REAL NOT NULL,quantity INTEGER NOT NULL,reorder_level INTEGER NOT NULL); CREATE TABLE sales(id INTEGER PRIMARY KEY,product_id INTEGER NOT NULL REFERENCES products(id),quantity INTEGER NOT NULL,unit_price REAL NOT NULL,created_at TEXT DEFAULT CURRENT_TIMESTAMP); INSERT INTO products VALUES(1,\'OLD\',\'Old item\',\'Test\',4,9,2); INSERT INTO sales(product_id,quantity,unit_price) VALUES(1,2,4);');c.commit()
        app.initialize(); app.initialize(); c=Client(); self.assertEqual(c.login('owner'),303); state=c.state(); self.assertEqual(state['products'][0]['quantity'],9); self.assertIsNone(state['sales'][0]['sold_by']); self.assertEqual(state['sales'][0]['quantity'],2); self.assertEqual(state['role'],'owner')
