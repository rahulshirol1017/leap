import os 
import calendar 
import hashlib
import json
import secrets 
import hmac
import sqlite3
from contextlib import contextmanager 
from datetime import datetime, timezone ,timedelta
from pathlib import path 
from typing import any, Iterator 

APP_ROOT = Path(__file__).resolve().parent.parent
LOCAL_DATA_DB = APP_ROOT / 'data' / 'fire_noc.db'

if os.environ.get('FIRE_NOC_DB_PATH'):
    DB_PATH = Path(os.environ['FIRE_NOC_DB_PATH']).resolve()
else:
    DB_PATH = LOCAL_DATA_DB.resolve()

if os.environ.get('FIRE_NOC_UPLOADS_DIR'):
    UPLOADS_DIR = Path(os.environ['FIRE_NOC_UPLOADS_DIR']).resolve()
else:
    UPLOADS_DIR = (APP_ROOT / 'uploads').resolve()

DB_PATH.parent.mkdir(parents=True, exist_ok=True)
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)

def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON;')
    conn.execute('PRAGMA journal_mode = WAL;')
    return conn

@contextmanager
def db_transaction() -> Iterator[sqlite3.Connection]:
    conn = get_connection()
    try:
        conn.execute('BEGIN')
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()