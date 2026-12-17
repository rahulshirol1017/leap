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

def load_auth_user(user_id:int,conn:sqlite3.Connection|None = None)->dict[str,Any]|None:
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

def require_role(auth_user:dict[str,Any]|None,*roles:str)->dict[str,Any]:
     if not auth_user:
        raise PermissionError('Authentication required.')
    fresh_user = load_auth_user(int(auth_user['id']))
    if not fresh_user:
        raise PermissionError('Account not found.')
    if roles and fresh_user['role'] not in roles:
        raise PermissionError('Insufficient permissions for this action.')
    return fresh_user

def is_officer_assigned_to_customer(conn:sqlite3.Connection,officer_id:str,customer_id:str)->bool:
     for sql in (
        'SELECT 1 FROM officer_assignments WHERE officer_id = ? AND customer_id = ? LIMIT 1',
        'SELECT 1 FROM inspections WHERE officer_id = ? AND customer_id = ? LIMIT 1',
        'SELECT 1 FROM follow_ups WHERE officer_id = ? AND customer_id = ? LIMIT 1',
        'SELECT 1 FROM enforcement_cases WHERE officer_id = ? AND customer_id = ? LIMIT 1',
    ):
        if conn.execute(sql, (officer_id, customer_id)).fetchone():
            return True
    return False

def can_access_customer_record(conn:sqlite3.Connection,auth_user:dict[str,Any]|None,customer_id:str)->bool:
    if not auth_user:
        return False
    if auth_user['role'] == 'admin':
        return True
    if auth_user['role'] == 'customer':
        return auth_user.get('customerId') == customer_id
    if auth_user['role'] == 'officer' and auth_user.get('officerId'):
        return is_officer_assigned_to_customer(conn, auth_user['officerId'], customer_id)
    return False
def log_audit(conn:sqlite3.Connection,actor_user_id: int|None,actor_role:str,action:str,entity_type:str,entity_id:str,customer_id:str|None,details:str,)->None:
    conn.execute(
        """
        INSERT INTO audit_logs (actor_user_id, actor_role, action, entity_type, entity_id, customer_id, details)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (actor_user_id, actor_role, action, entity_type, entity_id, customer_id, details),
    )
def create_notification(conn.sqlite3.Connection,user_id:int,customer_id:str|None, title:str,message:str,category:str,channel:str='in_app',)->None:
     conn.execute(
        """
        INSERT INTO notifications (user_id, customer_id, channel, title, message, category)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (user_id, customer_id, channel, title, message, category),
    )
def notify_all_admins(conn:sqlite3:Connection,customer_id:str|None,title:str,message:str,category:str,)->None:
    admins = conn.execute("SELECT id FROM users WHERE role = 'admin'").fetchall()
    for a in admins:
        create_notification(conn, a['id'], customer_id, title, message, category, 'in_app')
