"""StockPilot inventory and sales database logic. Adapted from the planning and deployment versions."""
import math
import os
import sqlite3
import tempfile
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DB = Path(os.environ.get('STOCKPILOT_DB', ROOT / 'data' / 'inventory.db'))
SEED = [('SKU-101','Notebook A5','Stationery',3.5,24,8),
        ('SKU-102','Ballpoint Pen','Stationery',1.2,7,10),
        ('SKU-103','Coffee 250g','Groceries',8.5,14,5),
        ('SKU-104','Hand Soap','Household',4.0,3,6),
        ('SKU-105','Rice 1kg','Groceries',6.75,18,7)]
@contextmanager
def connect():
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    try:
        with c:
            yield c
    finally:
        c.close()


def initialize():
    DB.parent.mkdir(parents=True, exist_ok=True)
    with connect() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS products(
            id INTEGER PRIMARY KEY, sku TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
            category TEXT NOT NULL, price REAL NOT NULL CHECK(price>=0),
            quantity INTEGER NOT NULL CHECK(quantity>=0),
            reorder_level INTEGER NOT NULL DEFAULT 5 CHECK(reorder_level>=0));
            CREATE TABLE IF NOT EXISTS sales(id INTEGER PRIMARY KEY,
            product_id INTEGER NOT NULL REFERENCES products(id),
            quantity INTEGER NOT NULL CHECK(quantity>0), unit_price REAL NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP);''')
        c.execute('BEGIN IMMEDIATE')
        cols={r['name'] for r in c.execute('PRAGMA table_info(sales)')}
        if 'sold_by' not in cols: c.execute('ALTER TABLE sales ADD COLUMN sold_by TEXT')
        if 'seller_name' not in cols: c.execute('ALTER TABLE sales ADD COLUMN seller_name TEXT')
        if not c.execute('SELECT COUNT(*) FROM products').fetchone()[0]:
            c.executemany('INSERT INTO products(sku,name,category,price,quantity,reorder_level) VALUES(?,?,?,?,?,?)', SEED)


def state(role, username=None, all_sales=True):
    with connect() as c:
        products = [dict(r) for r in c.execute('SELECT * FROM products ORDER BY id')]
        sql='SELECT s.*,p.name FROM sales s JOIN products p ON p.id=s.product_id'
        sales = [dict(r) for r in c.execute(sql+(' WHERE s.sold_by=?' if not all_sales else '')+' ORDER BY s.id DESC', (username,) if not all_sales else ())]
    return {'products': products, 'sales': sales, 'role': role}


def numeric(value, minimum=0, integer=True):
    if isinstance(value, bool) or value is None:
        raise ValueError('Enter a valid numeric value.')
    try:
        n = float(value)
    except (ValueError, TypeError, OverflowError):
        raise ValueError('Enter a valid numeric value.') from None
    if not math.isfinite(n) or not minimum <= n <= 1_000_000_000 or (integer and not n.is_integer()):
        raise ValueError('Enter a valid numeric value.')
    return int(n) if integer else round(n,2)


def product_fields(b):
    values = []
    for field in ('sku','name','category'):
        v = b.get(field)
        if not isinstance(v,str) or not v.strip() or len(v.strip())>100:
            raise ValueError('Complete all product fields (maximum 100 characters).')
        values.append(v.strip().upper() if field=='sku' else v.strip())
    return (*values,numeric(b.get('price'),integer=False),numeric(b.get('quantity')),numeric(b.get('reorder_level')))


def mutate(action, b, role, username=None, seller_name=None):
    if action not in ('add','edit','restock','sell'):
        raise ValueError('Unknown action.')
    if role != 'owner' and action != 'sell':
        raise PermissionError('Owner access is required.')
    with connect() as c:
        # Serialize stock changes and the related sale in a single transaction.
        c.execute('BEGIN IMMEDIATE')
        if action in ('add','edit'):
            pid = numeric(b.get('id'),1) if action=='edit' else None
            if action == 'edit':
                existing = c.execute('SELECT quantity FROM products WHERE id=?', (pid,)).fetchone()
                if not existing:
                    raise ValueError('Product not found.')
                b = {**b, 'quantity': existing['quantity']}
            fields = product_fields(b)
            if c.execute('SELECT id FROM products WHERE UPPER(sku)=? AND (? IS NULL OR id<>?)',(fields[0],pid,pid)).fetchone():
                raise ValueError('SKU already exists.')
            if action=='add':
                c.execute('INSERT INTO products(sku,name,category,price,quantity,reorder_level) VALUES(?,?,?,?,?,?)',fields)
            elif not c.execute('UPDATE products SET sku=?,name=?,category=?,price=?,quantity=?,reorder_level=? WHERE id=?',(*fields,pid)).rowcount:
                raise ValueError('Product not found.')
        else:
            pid = numeric(b.get('product_id' if action=='sell' else 'id'),1)
            qty = numeric(b.get('quantity'),1)
            p = c.execute('SELECT price,quantity FROM products WHERE id=?',(pid,)).fetchone()
            if not p:
                raise ValueError('Product not found.')
            if action=='restock':
                if p['quantity']+qty>1_000_000_000:
                    raise ValueError('Stock limit exceeded.')
                c.execute('UPDATE products SET quantity=quantity+? WHERE id=?',(qty,pid))
            else:
                if qty>p['quantity']:
                    raise ValueError('Insufficient stock or invalid product.')
                c.execute('UPDATE products SET quantity=quantity-? WHERE id=?',(qty,pid))
                c.execute('INSERT INTO sales(product_id,quantity,unit_price,sold_by,seller_name) VALUES(?,?,?,?,?)',(pid,qty,p['price'],username,seller_name))


def backup_bytes():
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/'backup.db'
        with connect() as source:
            target=sqlite3.connect(path)
            try:
                source.backup(target)
            finally:
                target.close()
        return path.read_bytes()


