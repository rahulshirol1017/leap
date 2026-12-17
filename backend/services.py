from collections import defaultdict
import hashlib
import json
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from backend.auth import (
    can_access_customer_record,
    create_notification,
    load_auth_user,
    log_audit,
    notify_all_admins,
    require_role,
    resolve_safe_upload_path,
    save_uploaded_file,
)
from backend.compliance_engine import run_compliance_sweep
from backend.db import (
    add_months,
    compute_compliance_score,
    db_transaction,
    generate_application_id,
    generate_customer_id,
    generate_noc_number,
    get_connection,
    get_rule,
    hash_password,
    iso_date_offset,
    row_to_dict,
    rows_to_dicts,
    utc_now_sql,
    verify_password,
)

STANDARD_SLOTS = ['09:30 AM', '11:00 AM', '01:30 PM', '03:00 PM', '04:30 PM']


def get_bootstrap_status() -> dict[str, bool]:
    conn = get_connection()
    try:
        cnt = conn.execute("SELECT COUNT(*) as c FROM users WHERE role = 'admin'").fetchone()['c']
        return {'needsAdminSetup': cnt == 0}
    finally:
        conn.close()


def setup_admin(name: str, email: str, phone: str, password: str) -> dict[str, Any]:
    if not name or not email or not password or len(password) < 8:
        raise ValueError('Name, email, and a strong password (min 8 chars) are required.')
    normalized_email = email.strip().lower()

    with db_transaction() as conn:
        admin_count = conn.execute("SELECT COUNT(*) as c FROM users WHERE role = 'admin'").fetchone()['c']
        if admin_count > 0:
            raise PermissionError('Department administrator account is already configured.')
        if conn.execute('SELECT id FROM users WHERE email = ?', (normalized_email,)).fetchone():
            raise ValueError('An account with this email already exists.')
        cur = conn.execute(
            "INSERT INTO users (email, password_hash, role, name, phone) VALUES (?, ?, 'admin', ?, ?)",
            (normalized_email, hash_password(password), name.strip(), (phone or '').strip()),
        )
        user_id = int(cur.lastrowid)
        log_audit(
            conn,
            user_id,
            'admin',
            'ADMIN_BOOTSTRAPPED',
            'user',
            str(user_id),
            None,
            f'Initial department administrator created ({normalized_email})',
        )
    user = load_auth_user(user_id)
    assert user is not None
    return user
def register_customer(name: str, email: str, phone: str, address: str, password: str) -> dict[str, Any]:
    if not name or not email or not phone or not password or len(password) < 6:
        raise ValueError('Name, email, phone, and a password (min 6 chars) are required.')
    normalized_email = email.strip().lower()

    with db_transaction() as conn:
        if conn.execute('SELECT id FROM users WHERE email = ?', (normalized_email,)).fetchone():
            raise ValueError('An account with this email already exists.')
        cur = conn.execute(
            "INSERT INTO users (email, password_hash, role, name, phone) VALUES (?, ?, 'customer', ?, ?)",
            (normalized_email, hash_password(password), name.strip(), phone.strip()),
        )
        user_id = int(cur.lastrowid)
        customer_id = generate_customer_id(conn)
        conn.execute(
            'INSERT INTO customers (id, user_id, full_name, email, phone, address) VALUES (?, ?, ?, ?, ?, ?)',
            (customer_id, user_id, name.strip(), normalized_email, phone.strip(), (address or '').strip()),
        )
        create_notification(
            conn,
            user_id,
            customer_id,
            'Permanent Customer ID Issued',
            f'Welcome! Your permanent Fire NOC Customer ID is {customer_id}. This ID remains permanently linked to all your applications and NOCs.',
            'account',
            'in_app',
        )
        log_audit(
            conn,
            user_id,
            'customer',
            'CUSTOMER_REGISTERED',
            'customer',
            customer_id,
            customer_id,
            f'Customer account created for {normalized_email}',
        )
    user = load_auth_user(user_id)
    assert user is not None
    return user

def login_user(email: str, password: str, allowed_roles: tuple[str, ...] | None = None) -> dict[str, Any]:
    if not email or not password:
        raise ValueError('Email and password are required.')
    normalized_email = email.strip().lower()
    with db_transaction() as conn:
        row = conn.execute('SELECT id, password_hash FROM users WHERE email = ?', (normalized_email,)).fetchone()
        if not row or not verify_password(password, row['password_hash']):
            raise PermissionError('Invalid email or password.')
        auth_user = load_auth_user(int(row['id']), conn)
        assert auth_user is not None
        if allowed_roles and auth_user['role'] not in allowed_roles:
            if allowed_roles == ('customer',):
                raise PermissionError('This portal is restricted to registered customer accounts.')
            raise PermissionError('Access denied: Department Administrator or Officer credentials are required.')
        log_audit(
            conn,
            auth_user['id'],
            auth_user['role'],
            'USER_LOGIN',
            'user',
            str(auth_user['id']),
            auth_user.get('customerId'),
            'User signed in',
        )
        return auth_user

def request_password_reset(email: str) -> str:
    if not email:
        raise ValueError('Email is required.')
    normalized_email = email.strip().lower()
    with db_transaction() as conn:
        user = conn.execute('SELECT id, role FROM users WHERE email = ?', (normalized_email,)).fetchone()
        if not user:
            return 'If an account matches this email, a recovery code has been issued.'
        raw_code = secrets.token_hex(4).upper()
        token_hash = hashlib.sha256(raw_code.encode('utf-8')).hexdigest()
        expires_at = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()
        conn.execute(
            'INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?, ?, ?)',
            (user['id'], token_hash, expires_at),
        )
        log_audit(conn, user['id'], user['role'], 'PASSWORD_RESET_REQUESTED', 'user', str(user['id']), None, 'Password recovery code generated')
    return 'If an account matches this email, a password recovery request has been recorded.'

def request_password_reset(email: str) -> str:
    if not email:
        raise ValueError('Email is required.')
    normalized_email = email.strip().lower()
    with db_transaction() as conn:
        user = conn.execute('SELECT id, role FROM users WHERE email = ?', (normalized_email,)).fetchone()
        if not user:
            return 'If an account matches this email, a recovery code has been issued.'
        raw_code = secrets.token_hex(4).upper()
        token_hash = hashlib.sha256(raw_code.encode('utf-8')).hexdigest()
        expires_at = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()
        conn.execute(
            'INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?, ?, ?)',
            (user['id'], token_hash, expires_at),
        )
        log_audit(conn, user['id'], user['role'], 'PASSWORD_RESET_REQUESTED', 'user', str(user['id']), None, 'Password recovery code generated')
    return 'If an account matches this email, a password recovery request has been recorded.'


def complete_password_reset(email: str, code: str, new_password: str) -> str:
    if not email or not code or not new_password or len(new_password) < 6:
        raise ValueError('Email, recovery code, and new password (min 6 chars) are required.')
    normalized_email = email.strip().lower()
    with db_transaction() as conn:
        user = conn.execute('SELECT id, role FROM users WHERE email = ?', (normalized_email,)).fetchone()
        if not user:
            raise ValueError('Invalid recovery request.')
        token_hash = hashlib.sha256(code.strip().upper().encode('utf-8')).hexdigest()
        reset_row = conn.execute(
            'SELECT * FROM password_resets WHERE user_id = ? AND token_hash = ? AND used = 0 ORDER BY id DESC LIMIT 1',
            (user['id'], token_hash),
        ).fetchone()
        if not reset_row:
            raise ValueError('Invalid or expired recovery code.')
        exp_dt = datetime.fromisoformat(reset_row['expires_at'].replace('Z', '+00:00'))
        if exp_dt < datetime.now(timezone.utc):
            raise ValueError('Invalid or expired recovery code.')
        conn.execute('UPDATE users SET password_hash = ? WHERE id = ?', (hash_password(new_password), user['id']))
        conn.execute('UPDATE password_resets SET used = 1 WHERE id = ?', (reset_row['id'],))
        log_audit(conn, user['id'], user['role'], 'PASSWORD_RESET_COMPLETED', 'user', str(user['id']), None, 'Password updated via recovery flow')
    return 'Password updated successfully. You may now sign in.'


def get_rules(auth_user: dict[str, Any]) -> list[dict[str, Any]]:
    require_role(auth_user, 'customer', 'officer', 'admin')
    conn = get_connection()
    try:
        rows = conn.execute('SELECT * FROM government_rules ORDER BY key').fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d['value'] = json.loads(d['value_json'])
            out.append(d)
        return out
    finally:
        conn.close()