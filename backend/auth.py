import os 
import re
import secrets
import sqlite3
import time
from pathlib import path
from typing import any

from.backend.db import UPLOADS_DIR,get_connection

ALLOWED_MIME_TYPES:dict[str,str]={
    'application/pdf':'.pdf',
    'image/png':'.png',
    'image/jpeg':'.jpeg',
    'image/jpg':'.jpg',
}

ALLOWED_VIDEO_MIME_TYPES:dict[str,str]={
    'video/mp4':'.mp4',
    'video/quicktime':'.mov',
    'video/webm':'.webm',
    'video/x-msvideo':'.avi',
    'video/avi':'.avi',
}

MAX_UPLOAD_BYTES=5*1024*1024 #5MB
MAX_VIDEO_UPLOAD_BYTES=25*1024*1024 #25MB

def load_auth_user(user_id:int,conn:sqlite3.Connections= |None = None)->dict[str,Any]|None:
    close_conn=False
    if conn is None:
        conn=get_connection()
        close_conn=True
    try:
        user=conn.execute('SELECT id,email,role,name FROM users WHERE id=?',(user_id,)).fetchone()
        if not user:
            return None
        result:dict[str,Any]={
            'id':user['id'],
            'email':user['email'],
            'role':user['role'],
            'name':user['name'],
        }

        if user['role']=='customer':
            cust=conn.execute('SELECT id FROM customers WHERE user_id=?',(user['id'],)).fetchone()
            if cust:
                result['customerId']=cust['id']
            elif user['role']=='officer':
                off=conn.execute('SELECT id FROM officers WHERE user_id=?',(user['id'],)).fetchone()
                if off:
                    result['officerId']=off['id']
                return result
            finally:
                if close_conn:
                    conn.close()