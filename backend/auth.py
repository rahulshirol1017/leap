import os
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

from backend.db import UPLOADS_DIR, get_connection

ALLOWED_MIME_TYPES = {'application/pdf': '.pdf', 'image/png': '.png', 'image/jpeg': '.jpg', 'image/jpg': '.jpg'}
ALLOWED_VIDEO_MIME_TYPES = {'video/mp4': '.mp4', 'video/quicktime': '.mov', 'video/webm': '.webm', 'video/x-msvideo': '.avi', 'video/avi': '.avi'}
_DOC_EXT_SUFFIXES = (('.pdf', '.pdf'), ('.png', '.png'), ('.jpg', '.jpg'), ('.jpeg', '.jpg'))
_VID_EXT_SUFFIXES = (('.mp4', '.mp4'), ('.m4v', '.mp4'), ('.mov', '.mov'), ('.webm', '.webm'), ('.avi', '.avi'))
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_VIDEO_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB


def load_auth_user(user_id: int, conn: sqlite3.Connection | None = None) -> dict[str, Any] | None:
    close_conn = False
    if conn is None:
        conn = get_connection()
        close_conn = True
    try:
        user = conn.execute('SELECT id, email, role, name FROM users WHERE id = ?', (user_id,)).fetchone()
        if not user:
            return None
        result: dict[str, Any] = {
            'id': user['id'],
            'email': user['email'],
            'role': user['role'],
            'name': user['name'],
        }
        if user['role'] == 'customer':
            cust = conn.execute('SELECT id FROM customers WHERE user_id = ?', (user['id'],)).fetchone()
            if cust:
                result['customerId'] = cust['id']
        elif user['role'] == 'officer':
            off = conn.execute('SELECT id FROM officers WHERE user_id = ?', (user['id'],)).fetchone()
            if off:
                result['officerId'] = off['id']
        return result
    finally:
        if close_conn:
            conn.close()


def require_role(auth_user: dict[str, Any] | None, *roles: str) -> dict[str, Any]:
    if not auth_user:
        raise PermissionError('Authentication required.')
    fresh_user = load_auth_user(int(auth_user['id']))
    if not fresh_user:
        raise PermissionError('Account not found.')
    if roles and fresh_user['role'] not in roles:
        raise PermissionError('Insufficient permissions for this action.')
    return fresh_user


def is_officer_assigned_to_customer(conn: sqlite3.Connection, officer_id: str, customer_id: str) -> bool:
    for table in ('officer_assignments', 'inspections', 'follow_ups', 'enforcement_cases'):
        if conn.execute(f'SELECT 1 FROM {table} WHERE officer_id = ? AND customer_id = ? LIMIT 1', (officer_id, customer_id)).fetchone():
            return True
    return False


def can_access_customer_record(conn: sqlite3.Connection, auth_user: dict[str, Any] | None, customer_id: str) -> bool:
    if not auth_user:
        return False
    if auth_user['role'] == 'admin':
        return True
    if auth_user['role'] == 'customer':
        return auth_user.get('customerId') == customer_id
    if auth_user['role'] == 'officer' and auth_user.get('officerId'):
        return is_officer_assigned_to_customer(conn, auth_user['officerId'], customer_id)
    return False


def log_audit(
    conn: sqlite3.Connection,
    actor_user_id: int | None,
    actor_role: str,
    action: str,
    entity_type: str,
    entity_id: str,
    customer_id: str | None,
    details: str,
) -> None:
    conn.execute(
        """
        INSERT INTO audit_logs (actor_user_id, actor_role, action, entity_type, entity_id, customer_id, details)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (actor_user_id, actor_role, action, entity_type, entity_id, customer_id, details),
    )


def create_notification(
    conn: sqlite3.Connection,
    user_id: int,
    customer_id: str | None,
    title: str,
    message: str,
    category: str,
    channel: str = 'in_app',
) -> None:
    conn.execute(
        """
        INSERT INTO notifications (user_id, customer_id, channel, title, message, category)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (user_id, customer_id, channel, title, message, category),
    )


def notify_all_admins(
    conn: sqlite3.Connection,
    customer_id: str | None,
    title: str,
    message: str,
    category: str,
) -> None:
    admins = conn.execute("SELECT id FROM users WHERE role = 'admin'").fetchall()
    for a in admins:
        create_notification(conn, a['id'], customer_id, title, message, category, 'in_app')


def save_uploaded_file(
    file_name: str,
    mime_type: str,
    raw_bytes: bytes,
    *,
    allow_video: bool = False,
    allow_documents: bool = True,
    allow_any: bool = False,
) -> dict[str, Any]:
    mime_l = (mime_type or '').lower().split(';', 1)[0].strip()
    lower_name = (file_name or '').lower()
    ext: str | None = None

    if allow_documents:
        ext = ALLOWED_MIME_TYPES.get(mime_l) or next((e for s, e in _DOC_EXT_SUFFIXES if lower_name.endswith(s)), None)

    is_video = ext in ('.mp4', '.mov', '.webm', '.avi')
    if not ext and allow_video:
        ext = ALLOWED_VIDEO_MIME_TYPES.get(mime_l) or next((e for s, e in _VID_EXT_SUFFIXES if lower_name.endswith(s)), None)
        is_video = bool(ext)

    if not ext and allow_any:
        raw_ext = Path(lower_name).suffix
        ext = raw_ext if (raw_ext and len(raw_ext) <= 10 and re.match(r'^\.[a-z0-9]+$', raw_ext)) else '.bin'

    if not ext:
        allowed_desc = 'MP4, MOV, WEBM, AVI' if (allow_video and not allow_documents) else (
            'PDF, PNG, JPEG, MP4, MOV, WEBM, AVI' if allow_video else 'PDF, PNG, JPEG'
        )
        raise ValueError(f'Unsupported file type. Allowed formats: {allowed_desc}.')

    max_limit, max_label = (MAX_VIDEO_UPLOAD_BYTES, '25 MB') if is_video else (MAX_UPLOAD_BYTES, '5 MB')
    if not raw_bytes or len(raw_bytes) > max_limit:
        raise ValueError(f'File must be non-empty and under {max_label}.')

    if ext == '.pdf' and raw_bytes[:4] != b'%PDF':
        raise ValueError('Invalid PDF file signature.')
    if ext == '.png' and raw_bytes[:4] != b'\x89PNG':
        raise ValueError('Invalid PNG file signature.')
    if ext == '.jpg' and not (len(raw_bytes) >= 2 and raw_bytes[0] == 0xFF and raw_bytes[1] == 0xD8):
        raise ValueError('Invalid JPEG file signature.')
    if ext in ('.mp4', '.mov') and not any(t in (raw_bytes[4:12] if len(raw_bytes) >= 12 else b'') for t in (b'ftyp', b'moov', b'mdat', b'wide', b'free', b'skip')):
        raise ValueError('Invalid MP4/MOV video file signature.')
    if ext == '.webm' and raw_bytes[:4] != b'\x1a\x45\xdf\xa3':
        raise ValueError('Invalid WEBM video file signature.')
    if ext == '.avi' and not (len(raw_bytes) >= 12 and raw_bytes[:4] == b'RIFF' and raw_bytes[8:12] == b'AVI '):
        raise ValueError('Invalid AVI video file signature.')

    base_name = os.path.basename(file_name or 'document')
    safe_base = re.sub(r'[^a-zA-Z0-9._-]', '_', base_name)[:60] or 'document'
    storage_name = f'{int(time.time() * 1000)}_{secrets.token_hex(6)}{ext}'
    resolved = (UPLOADS_DIR / storage_name).resolve()
    if resolved.parent != UPLOADS_DIR.resolve():
        raise ValueError('Invalid upload storage path.')
    resolved.write_bytes(raw_bytes)
    return {
        'storageName': storage_name,
        'fileSize': len(raw_bytes),
        'safeFileName': safe_base,
        'mimeType': mime_type or ('video/mp4' if ext == '.mp4' else 'application/octet-stream'),
    }


def resolve_safe_upload_path(storage_name: str) -> Path | None:
    raw = str(storage_name or '').strip()
    if not raw:
        return None
    uploads_root = UPLOADS_DIR.resolve()
    candidates: list[Path] = []
    p = Path(raw)
    if p.is_absolute():
        candidates.append(p.resolve())
    else:
        candidates.append((uploads_root / p).resolve())
    base_name = os.path.basename(raw)
    if base_name:
        candidates.append((uploads_root / base_name).resolve())
    for candidate in candidates:
        if candidate.is_relative_to(uploads_root) and candidate.is_file():
            return candidate
    return None
