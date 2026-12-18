from collections import defaultdict
import hashlib, json, secrets, sqlite3, time
from datetime import datetime, timedelta, timezone
from typing import Any
from backend.auth import (
    can_access_customer_record, create_notification, load_auth_user, log_audit,
    notify_all_admins, require_role, save_uploaded_file,
)
from backend.compliance_engine import run_compliance_sweep
from backend.db import (
    add_months, db_transaction, generate_application_id, generate_customer_id,
    generate_noc_number, get_connection, get_rule, hash_password,
    iso_date_offset, row_to_dict, rows_to_dicts, utc_now_sql, verify_password,
)

STANDARD_SLOTS = ['09:30 AM', '11:00 AM', '01:30 PM', '03:00 PM', '04:30 PM']
_OFFICER_CUSTOMER_SCOPE = (
    'SELECT customer_id FROM officer_assignments WHERE officer_id = ? '
    'UNION SELECT customer_id FROM inspections WHERE officer_id = ? '
    'UNION SELECT customer_id FROM follow_ups WHERE officer_id = ? '
    'UNION SELECT customer_id FROM enforcement_cases WHERE officer_id = ?'
)
_LOCKED_DOC_STATUSES = ('Pending Final Headquarters Approval', 'NOC Approved', 'NOC Issued', 'NOC Issuance Rejected', 'Rejected')
_S2_ASSIGN_STATUSES = ('Second Inspection Pending', 'Second Appointment Booked', 'Second Inspection Unsuccessful', 'Second Inspection Corrections Required', 'Final Inspection Rejected')


def _fetch_app_ctx(conn: sqlite3.Connection, app_id: str, customer_id: str | None = None) -> sqlite3.Row:
    sql = ('SELECT a.*, c.user_id as customer_user_id, c.full_name as customer_name, e.name as establishment_name '
           'FROM applications a JOIN customers c ON c.id=a.customer_id JOIN establishments e ON e.id=a.establishment_id '
           'WHERE a.id=?' + (' AND a.customer_id=?' if customer_id is not None else ''))
    row = conn.execute(sql, (app_id, customer_id) if customer_id is not None else (app_id,)).fetchone()
    if not row:
        raise LookupError('Application not found.')
    return row


def _notify_app_templated(conn: sqlite3.Connection, app_row: sqlite3.Row, event_key: str, category: str, fallback_title: str, fallback_body: str, *, remarks: str = '', extra_ctx: dict[str, Any] | None = None, user_id: int | None = None) -> None:
    ctx: dict[str, Any] = {'customer_id': app_row['customer_id'], 'customer_name': app_row['customer_name'], 'application_id': app_row['id'], 'establishment_name': app_row['establishment_name'], 'remarks': remarks}
    if extra_ctx:
        ctx.update(extra_ctx)
    _send_templated_notification(conn, user_id=user_id if user_id is not None else app_row['customer_user_id'], customer_id=app_row['customer_id'], event_key=event_key, category=category, context=ctx, fallback_title=fallback_title, fallback_body=fallback_body)


# ==================== AUTHENTICATION ====================

def get_bootstrap_status() -> dict[str, bool]:
    conn = get_connection()
    try:
        return {'needsAdminSetup': conn.execute("SELECT COUNT(*) as c FROM users WHERE role='admin'").fetchone()['c'] == 0}
    finally:
        conn.close()


def setup_admin(name: str, email: str, phone: str, password: str) -> dict[str, Any]:
    if not name or not email or not password or len(password) < 8:
        raise ValueError('Name, email, and a strong password (min 8 chars) are required.')
    norm = email.strip().lower()
    with db_transaction() as conn:
        if conn.execute("SELECT COUNT(*) as c FROM users WHERE role='admin'").fetchone()['c'] > 0:
            raise PermissionError('Department administrator account is already configured.')
        if conn.execute('SELECT id FROM users WHERE email=?', (norm,)).fetchone():
            raise ValueError('An account with this email already exists.')
        uid = int(conn.execute("INSERT INTO users (email, password_hash, role, name, phone) VALUES (?, ?, 'admin', ?, ?)", (norm, hash_password(password), name.strip(), (phone or '').strip())).lastrowid)
        log_audit(conn, uid, 'admin', 'ADMIN_BOOTSTRAPPED', 'user', str(uid), None, f'Initial department administrator created ({norm})')
    user = load_auth_user(uid); assert user is not None
    return user


def register_customer(name: str, email: str, phone: str, address: str, password: str) -> dict[str, Any]:
    if not name or not email or not phone or not password or len(password) < 6:
        raise ValueError('Name, email, phone, and a password (min 6 chars) are required.')
    norm = email.strip().lower()
    with db_transaction() as conn:
        if conn.execute('SELECT id FROM users WHERE email=?', (norm,)).fetchone():
            raise ValueError('An account with this email already exists.')
        uid = int(conn.execute("INSERT INTO users (email, password_hash, role, name, phone) VALUES (?, ?, 'customer', ?, ?)", (norm, hash_password(password), name.strip(), phone.strip())).lastrowid)
        cid = generate_customer_id(conn)
        conn.execute('INSERT INTO customers (id, user_id, full_name, email, phone, address) VALUES (?, ?, ?, ?, ?, ?)', (cid, uid, name.strip(), norm, phone.strip(), (address or '').strip()))
        create_notification(conn, uid, cid, 'Permanent Customer ID Issued', f'Welcome! Your permanent Fire NOC Customer ID is {cid}. This ID remains permanently linked to all your applications and NOCs.', 'account', 'in_app')
        log_audit(conn, uid, 'customer', 'CUSTOMER_REGISTERED', 'customer', cid, cid, f'Customer account created for {norm}')
    user = load_auth_user(uid); assert user is not None
    return user


def login_user(email: str, password: str, allowed_roles: tuple[str, ...] | None = None) -> dict[str, Any]:
    if not email or not password:
        raise ValueError('Email and password are required.')
    norm = email.strip().lower()
    with db_transaction() as conn:
        row = conn.execute('SELECT id, password_hash FROM users WHERE email=?', (norm,)).fetchone()
        if not row or not verify_password(password, row['password_hash']):
            raise PermissionError('Invalid email or password.')
        auth_user = load_auth_user(int(row['id']), conn); assert auth_user is not None
        if allowed_roles and auth_user['role'] not in allowed_roles:
            raise PermissionError('This portal is restricted to registered customer accounts.' if allowed_roles == ('customer',) else 'Access denied: Department Administrator or Officer credentials are required.')
        log_audit(conn, auth_user['id'], auth_user['role'], 'USER_LOGIN', 'user', str(auth_user['id']), auth_user.get('customerId'), 'User signed in')
        return auth_user


def request_password_reset(email: str) -> str:
    if not email:
        raise ValueError('Email is required.')
    norm = email.strip().lower()
    with db_transaction() as conn:
        user = conn.execute('SELECT id, role FROM users WHERE email=?', (norm,)).fetchone()
        if not user:
            return 'If an account matches this email, a recovery code has been issued.'
        thash = hashlib.sha256(secrets.token_hex(4).upper().encode('utf-8')).hexdigest()
        conn.execute('INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?, ?, ?)', (user['id'], thash, (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()))
        log_audit(conn, user['id'], user['role'], 'PASSWORD_RESET_REQUESTED', 'user', str(user['id']), None, 'Password recovery code generated')
    return 'If an account matches this email, a password recovery request has been recorded.'


def complete_password_reset(email: str, code: str, new_password: str) -> str:
    if not email or not code or not new_password or len(new_password) < 6:
        raise ValueError('Email, recovery code, and new password (min 6 chars) are required.')
    norm = email.strip().lower()
    with db_transaction() as conn:
        user = conn.execute('SELECT id, role FROM users WHERE email=?', (norm,)).fetchone()
        if not user:
            raise ValueError('Invalid recovery request.')
        rrow = conn.execute('SELECT * FROM password_resets WHERE user_id=? AND token_hash=? AND used=0 ORDER BY id DESC LIMIT 1', (user['id'], hashlib.sha256(code.strip().upper().encode('utf-8')).hexdigest())).fetchone()
        if not rrow or datetime.fromisoformat(rrow['expires_at'].replace('Z', '+00:00')) < datetime.now(timezone.utc):
            raise ValueError('Invalid or expired recovery code.')
        conn.execute('UPDATE users SET password_hash=? WHERE id=?', (hash_password(new_password), user['id']))
        conn.execute('UPDATE password_resets SET used=1 WHERE id=?', (rrow['id'],))
        log_audit(conn, user['id'], user['role'], 'PASSWORD_RESET_COMPLETED', 'user', str(user['id']), None, 'Password updated via recovery flow')
    return 'Password updated successfully. You may now sign in.'


# ==================== RULES, NOTIFICATIONS & GATES ====================

def get_rules(auth_user: dict[str, Any]) -> list[dict[str, Any]]:
    require_role(auth_user, 'customer', 'officer', 'admin')
    conn = get_connection()
    try:
        return [{**dict(r), 'value': json.loads(r['value_json'])} for r in conn.execute('SELECT * FROM government_rules ORDER BY key').fetchall()]
    finally:
        conn.close()


class _SafeFormatDict(defaultdict):
    def __missing__(self, key: str) -> str:
        return ''


def _send_templated_notification(conn: sqlite3.Connection, *, user_id: int, customer_id: str | None, event_key: str, category: str, context: dict[str, Any], fallback_title: str, fallback_body: str, fallback_channel: str = 'email') -> None:
    row = conn.execute('SELECT subject_template, body_template, channel FROM notification_templates WHERE event_key=?', (event_key,)).fetchone()
    safe_ctx = _SafeFormatDict(str, {k: ('' if v is None else str(v)) for k, v in context.items()})
    title, body, channel = fallback_title, fallback_body, fallback_channel
    if row:
        try:
            title = row['subject_template'].format_map(safe_ctx)
        except Exception:
            pass
        try:
            body = row['body_template'].format_map(safe_ctx)
        except Exception:
            pass
        channel = row['channel'] or fallback_channel
    create_notification(conn, user_id, customer_id, title, body, category, channel)


def _get_application_doc_gate(conn: sqlite3.Connection, app_id: str) -> dict[str, Any]:
    docs = rows_to_dicts(conn.execute('SELECT * FROM application_documents WHERE application_id=? ORDER BY id DESC', (app_id,)).fetchall())
    pending = [d for d in docs if d['status'] == 'Uploaded']
    deficient = [d for d in docs if d['status'] == 'Deficient' and not any(o['category'] == d['category'] and o['id'] > d['id'] and o['status'] in ('Uploaded', 'Verified') for o in docs)]
    verified = [d for d in docs if d['status'] == 'Verified']
    return {'docs': docs, 'total': len(docs), 'pending': pending, 'deficient': deficient, 'verified': verified, 'all_verified': bool(docs) and not pending and not deficient}


def _sync_application_status(conn: sqlite3.Connection, app_id: str, status: str, *, remarks: str | None = None, extra_sets: dict[str, Any] | None = None) -> None:
    cols, params = ['status=?', 'updated_at=?'], [status, utc_now_sql()]
    if remarks is not None:
        cols.append('remarks=?'); params.append(remarks)
    for k, v in (extra_sets or {}).items():
        cols.append(f'{k}=?'); params.append(v)
    conn.execute(f"UPDATE applications SET {','.join(cols)} WHERE id=?", (*params, app_id))
    tr = conn.execute('SELECT type FROM applications WHERE id=?', (app_id,)).fetchone()
    if tr and tr['type'] == 'renewal':
        conn.execute('UPDATE renewal_applications SET status=? WHERE application_id=?', (status, app_id))


def _get_two_stage_rules(conn: sqlite3.Connection) -> dict[str, Any]:
    return {
        'trainingRequired': bool(get_rule(conn, 'training_required', True)),
        'minPercentage': float(get_rule(conn, 'training_min_percentage', 40)),
        'minPersonnel': max(1, int(get_rule(conn, 'training_min_personnel', 1))),
        'certificateRequired': bool(get_rule(conn, 'training_certificate_required', True)),
        'secondVideoRequired': bool(get_rule(conn, 'second_inspection_video_required', True)),
    }


def _stage_insp_fetch(conn: sqlite3.Connection, app_id: str, stage: int) -> dict[str, Any] | None:
    return row_to_dict(conn.execute('SELECT i.*, o.name as officer_name, o.designation as officer_designation, o.phone as officer_phone FROM inspections i JOIN officers o ON o.id=i.officer_id WHERE i.application_id=? AND i.inspection_stage=? ORDER BY i.id DESC LIMIT 1', (app_id, stage)).fetchone())


def sync_expired_nocs(conn: sqlite3.Connection) -> int:
    now_sql, today, count = utc_now_sql(), iso_date_offset(0), 0
    for n in conn.execute("SELECT id, expiry_date, expires_at FROM noc_records WHERE status IN ('Active','Expiring Soon')").fetchall():
        exp_at = n['expires_at'] if 'expires_at' in n.keys() else ''
        if (exp_at and now_sql >= exp_at) or (not exp_at and n['expiry_date'] < today):
            conn.execute("UPDATE noc_records SET status='Expired' WHERE id=?", (n['id'],))
            count += 1
    return count


def _get_two_stage_verification_state(conn: sqlite3.Connection, app_id: str, *, for_customer: bool = False) -> dict[str, Any]:
    app_row = row_to_dict(conn.execute('SELECT * FROM applications WHERE id=?', (app_id,)).fetchone())
    doc_gate, rules_cfg = _get_application_doc_gate(conn, app_id), _get_two_stage_rules(conn)
    first_insp, second_insp = _stage_insp_fetch(conn, app_id, 1), _stage_insp_fetch(conn, app_id, 2)
    first_report = row_to_dict(conn.execute('SELECT fr.*, o.name as officer_name, hq.name as hq_reviewer_name FROM first_inspection_reports fr JOIN officers o ON o.id=fr.officer_id LEFT JOIN users hq ON hq.id=fr.hq_reviewed_by WHERE fr.application_id=? ORDER BY fr.id DESC LIMIT 1', (app_id,)).fetchone())
    final_report = row_to_dict(conn.execute('SELECT fn.*, o.name as officer_name, hq.name as hq_reviewer_name FROM final_inspection_reports fn JOIN officers o ON o.id=fn.officer_id LEFT JOIN users hq ON hq.id=fn.hq_reviewed_by WHERE fn.application_id=? ORDER BY fn.id DESC LIMIT 1', (app_id,)).fetchone())
    first_approved = bool(first_report and first_report.get('hq_status') == 'Approved')
    all_recs = rows_to_dicts(conn.execute('SELECT * FROM equipment_recommendations WHERE application_id=? ORDER BY id ASC', (app_id,)).fetchall())
    ev_rows = rows_to_dicts(conn.execute('SELECT * FROM inspection_evidence WHERE application_id=? ORDER BY id DESC', (app_id,)).fetchall())
    tr_rows = rows_to_dicts(conn.execute('SELECT tr.*, v.name as verifier_name, v.role as verifier_role FROM fire_safety_training_records tr LEFT JOIN users v ON v.id=tr.verified_by WHERE tr.application_id=? ORDER BY tr.id DESC', (app_id,)).fetchall())
    ver_tr_cnt = sum(1 for tr in tr_rows if tr['completion_status'] == 'Verified' and float(tr['training_percentage']) >= rules_cfg['minPercentage'] and (not rules_cfg['certificateRequired'] or bool(tr['evidence_storage_path']) or tr.get('verifier_role') == 'officer'))
    tr_ok = (not rules_cfg['trainingRequired']) or (ver_tr_cnt >= rules_cfg['minPersonnel'])
    all_eq_inst = bool(all_recs) and all(r['customer_status'] in ('Installed', 'Verified') and int(r['installed_quantity']) >= int(r['required_quantity']) for r in all_recs)
    all_eq_ver = bool(all_recs) and all(int(r['officer_verified_installed']) == 1 for r in all_recs)
    ready_conf, ready_ver = bool(app_row and app_row.get('equipment_readiness_confirmed')), bool(app_row and app_row.get('equipment_readiness_verified'))
    s2_videos = [e for e in ev_rows if e['evidence_stage'] == 'second_inspection_video']
    s2_unlocked = bool(doc_gate['all_verified'] and first_approved)
    eligible_noc = bool(s2_unlocked and first_insp and all_eq_ver and ready_ver and tr_ok and second_insp and second_insp['status'] == 'Successful' and final_report and final_report['outcome'] == 'Successful' and final_report['hq_status'] == 'Approved' and (not rules_cfg['secondVideoRequired'] or len(s2_videos) > 0) and app_row and app_row['status'] == 'Final Inspection Approved')
    reg_eq = rows_to_dicts(conn.execute('SELECT * FROM equipment WHERE customer_id=? ORDER BY id DESC', (app_row['customer_id'],)).fetchall()) if app_row else []
    app_appts = rows_to_dicts(conn.execute("SELECT ap.*, o.name as officer_name FROM appointments ap LEFT JOIN officers o ON o.id=ap.officer_id WHERE ap.application_id=? AND ap.activity_type='physical_inspection' ORDER BY ap.inspection_stage ASC, ap.id DESC", (app_id,)).fetchall()) if app_row else []
    return {
        'rules': rules_cfg, 'firstInspection': first_insp,
        'firstReport': {**first_report, 'customer_instructions': first_report['customer_instructions'] if first_approved else ''} if first_report else None,
        'firstApproved': first_approved, 'firstPhotos': [e for e in ev_rows if e['evidence_stage'] == 'first_inspection_photo'],
        'recommendations': all_recs if (not for_customer or first_approved) else [],
        'registeredEquipment': reg_eq, 'appointments': app_appts,
        'allRecommendationsInstalled': all_eq_inst, 'allRecommendationsOfficerVerified': all_eq_ver,
        'equipmentPhotos': [e for e in ev_rows if e['evidence_stage'] == 'customer_equipment_photo'],
        'equipmentCertificates': [e for e in ev_rows if e['evidence_stage'] == 'customer_equipment_certificate'],
        'equipmentReadinessConfirmed': ready_conf, 'equipmentReadinessVerified': ready_ver,
        'equipmentReadinessAt': app_row.get('equipment_readiness_at') if app_row else None,
        'equipmentReadinessNotes': app_row.get('equipment_readiness_notes', '') if app_row else '',
        'equipmentReadinessVerifierRemarks': app_row.get('equipment_readiness_verifier_remarks', '') if app_row else '',
        'trainingRecords': tr_rows, 'verifiedTrainingCount': ver_tr_cnt, 'trainingSatisfied': tr_ok,
        'secondInspectionUnlocked': s2_unlocked, 'secondInspection': second_insp, 'finalReport': final_report,
        'secondPhotos': [e for e in ev_rows if e['evidence_stage'] == 'second_inspection_photo'], 'secondVideos': s2_videos,
        'eligibleForNocInitiation': eligible_noc,
    }


def _try_unlock_second_inspection(conn: sqlite3.Connection, app_id: str, actor_user_id: int, actor_role: str = 'admin') -> bool:
    app_row = _fetch_app_ctx(conn, app_id)
    if not _get_two_stage_verification_state(conn, app_id)['secondInspectionUnlocked']:
        return False
    if app_row['status'] in ('Equipment Installation Pending', 'Readiness & Training Verification Pending'):
        _sync_application_status(conn, app_id, 'Second Inspection Pending', remarks='Equipment readiness and Fire Safety Training verified. Second Physical Inspection appointment booking unlocked.')
        _notify_app_templated(conn, app_row, 'training_verified', 'training', f'Second Inspection Unlocked ({app_id})', f'Fire safety training & equipment readiness for {app_id} verified. Second Physical Inspection booking is now open.', remarks='You may now book your Second Physical Inspection (Practical Fire Safety Trial) in Physical Verification.')
        log_audit(conn, actor_user_id, actor_role, 'SECOND_INSPECTION_UNLOCKED', 'application', app_id, app_row['customer_id'], 'All Stage 2 prerequisites verified')
        return True
    return False


def get_notifications(auth_user: dict[str, Any]) -> list[dict[str, Any]]:
    user = require_role(auth_user, 'customer', 'officer', 'admin')
    conn = get_connection()
    try:
        return rows_to_dicts(conn.execute('SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 60', (user['id'],)).fetchall())
    finally:
        conn.close()


def mark_all_notifications_read(auth_user: dict[str, Any]) -> None:
    user = require_role(auth_user, 'customer', 'officer', 'admin')
    with db_transaction() as conn:
        conn.execute('UPDATE notifications SET is_read=1 WHERE user_id=?', (user['id'],))


# ==================== CUSTOMER PORTAL ====================

def _load_shared_customer_bundle(conn: sqlite3.Connection, customer_id: str, *, for_customer: bool) -> dict[str, Any]:
    apps = rows_to_dicts(conn.execute('SELECT a.*, e.name as establishment_name, e.address as establishment_address, e.building_type, e.building_usage, e.area_sqft, e.floors, e.occupancy_count, e.safety_arrangements FROM applications a JOIN establishments e ON e.id=a.establishment_id WHERE a.customer_id=? ORDER BY a.updated_at DESC', (customer_id,)).fetchall())
    insps = rows_to_dicts(conn.execute('SELECT i.*, o.name as officer_name, o.designation as officer_designation, o.phone as officer_phone, ir.id as report_id, ir.inspection_date, ir.findings, ir.equipment_condition, ir.compliance_observations, ir.violations_identified, ir.recommended_actions, ir.final_remarks, ir.submitted_at FROM inspections i JOIN officers o ON o.id=i.officer_id LEFT JOIN inspection_reports ir ON ir.inspection_id=i.id WHERE i.customer_id=? ORDER BY i.id DESC', (customer_id,)).fetchall())
    _attach_inspection_two_stage_details(conn, insps)
    return {
        'establishments': rows_to_dicts(conn.execute('SELECT * FROM establishments WHERE customer_id=? ORDER BY id DESC', (customer_id,)).fetchall()),
        'applications': apps, 'twoStageByApp': {a['id']: _get_two_stage_verification_state(conn, a['id'], for_customer=for_customer) for a in apps if a['status'] != 'Draft'},
        'appointments': rows_to_dicts(conn.execute('SELECT ap.*, o.name as officer_name, o.designation as officer_designation, o.phone as officer_phone FROM appointments ap LEFT JOIN officers o ON o.id=ap.officer_id WHERE ap.customer_id=? ORDER BY ap.slot_date DESC, ap.id DESC', (customer_id,)).fetchall()),
        'inspections': insps,
        'nocs': rows_to_dicts(conn.execute('SELECT n.*, e.name as establishment_name, e.address as establishment_address, e.building_type FROM noc_records n JOIN establishments e ON e.id=n.establishment_id WHERE n.customer_id=? ORDER BY n.id DESC', (customer_id,)).fetchall()),
        'equipment': rows_to_dicts(conn.execute('SELECT * FROM equipment WHERE customer_id=? ORDER BY id DESC', (customer_id,)).fetchall()),
        'equipmentHistory': rows_to_dicts(conn.execute('SELECT eh.*, u.name as actor_name FROM equipment_history eh JOIN users u ON u.id=eh.acted_by WHERE eh.customer_id=? ORDER BY eh.id DESC', (customer_id,)).fetchall()),
        'violations': rows_to_dicts(conn.execute('SELECT v.*, o.name as officer_name FROM violations v JOIN officers o ON o.id=v.officer_id WHERE v.customer_id=? ORDER BY v.id DESC', (customer_id,)).fetchall()),
        'correctiveActions': rows_to_dicts(conn.execute('SELECT * FROM corrective_actions WHERE customer_id=? ORDER BY id DESC', (customer_id,)).fetchall()),
        'penalties': rows_to_dicts(conn.execute('SELECT * FROM penalties WHERE customer_id=? ORDER BY id DESC', (customer_id,)).fetchall()),
        'payments': rows_to_dicts(conn.execute('SELECT * FROM payments WHERE customer_id=? ORDER BY id DESC', (customer_id,)).fetchall()),
    }


def get_customer_overview(auth_user: dict[str, Any]) -> dict[str, Any]:
    cid = require_role(auth_user, 'customer')['customerId']
    with db_transaction() as wconn:
        sync_expired_nocs(wconn)
    conn = get_connection()
    try:
        return {
            **_load_shared_customer_bundle(conn, cid, for_customer=True),
            'customer': row_to_dict(conn.execute('SELECT * FROM customers WHERE id=?', (cid,)).fetchone()),
            'documents': rows_to_dicts(conn.execute('SELECT id, application_id, category, file_name, mime_type, file_size, status, reviewer_note, uploaded_at FROM application_documents WHERE customer_id=? ORDER BY id DESC', (cid,)).fetchall()),
            'followUps': rows_to_dicts(conn.execute('SELECT f.*, o.name as officer_name FROM follow_ups f LEFT JOIN officers o ON o.id=f.officer_id WHERE f.customer_id=? ORDER BY f.id DESC', (cid,)).fetchall()),
            'renewals': rows_to_dicts(conn.execute('SELECT * FROM renewal_applications WHERE customer_id=? ORDER BY id DESC', (cid,)).fetchall()),
            'requiredCategories': get_rule(conn, 'required_document_categories', []),
            'reminderDays': get_rule(conn, 'renewal_reminder_days', [30, 15, 7]),
        }
    finally:
        conn.close()


def save_or_submit_application(auth_user: dict[str, Any], *, application_id: str | None = None, app_type: str = 'new', action: str = 'submit', applicant_name: str, contact_phone: str, contact_email: str = '', establishment_name: str = '', establishment_address: str = '', building_type: str = 'Commercial', building_usage: str = 'General', area_sqft: int = 1000, floors: int = 1, occupancy_count: int = 10, safety_arrangements: str = '', previous_noc_id: int | None = None) -> dict[str, str]:
    user = require_role(auth_user, 'customer'); cid = user['customerId']
    if not str(applicant_name or '').strip() or not str(contact_phone or '').strip():
        raise ValueError('Applicant name and mobile number are required.')
    est_name = str(establishment_name or '').strip() or f"{applicant_name.strip()}'s Building"
    est_addr = str(establishment_address or '').strip() or '—'
    next_st = 'Draft' if action == 'draft' else 'Application Submitted'
    est_vals = (est_name, est_addr, building_type or 'Commercial', building_usage or 'General', int(area_sqft) or 1000, int(floors) or 1, int(occupancy_count) or 10, safety_arrangements or '')
    bldg_json = json.dumps({'areaSqft': area_sqft, 'floors': floors, 'occupancyCount': occupancy_count})

    with db_transaction() as conn:
        app_id, is_resub = (application_id or '').strip(), False
        if app_id:
            ex = conn.execute('SELECT * FROM applications WHERE id=? AND customer_id=?', (app_id, cid)).fetchone()
            if not ex:
                raise LookupError('Application not found.')
            if ex['status'] not in ('Draft', 'Document Corrections Required'):
                raise ValueError('Only Draft or Document Corrections Required applications can be edited.')
            if ex['status'] == 'Document Corrections Required':
                next_st, is_resub = ('Under Document Verification' if action == 'submit' else 'Document Corrections Required'), (action == 'submit')
            conn.execute('UPDATE establishments SET name=?, address=?, building_type=?, building_usage=?, area_sqft=?, floors=?, occupancy_count=?, safety_arrangements=? WHERE id=? AND customer_id=?', (*est_vals, ex['establishment_id'], cid))
            now_sql = utc_now_sql()
            conn.execute('UPDATE applications SET status=?, applicant_name=?, contact_phone=?, contact_email=?, building_details_json=?, submitted_at=?, updated_at=? WHERE id=? AND customer_id=?', (next_st, applicant_name, contact_phone or '', contact_email or '', bldg_json, now_sql if next_st == 'Application Submitted' else ex['submitted_at'], now_sql, app_id, cid))
        else:
            est_id = int(conn.execute('INSERT INTO establishments (customer_id, name, address, building_type, building_usage, area_sqft, floors, occupancy_count, safety_arrangements) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)', (cid, *est_vals)).lastrowid)
            app_id, ntype = generate_application_id(conn), ('renewal' if app_type == 'renewal' else 'new')
            conn.execute('INSERT INTO applications (id, customer_id, establishment_id, type, status, applicant_name, contact_phone, contact_email, building_details_json, submitted_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', (app_id, cid, est_id, ntype, next_st, applicant_name, contact_phone or '', contact_email or '', bldg_json, utc_now_sql() if next_st == 'Application Submitted' else None))
            if ntype == 'renewal':
                prev = conn.execute('SELECT id FROM noc_records WHERE id=? AND customer_id=?', (int(previous_noc_id), cid)).fetchone() if previous_noc_id else conn.execute('SELECT id FROM noc_records WHERE customer_id=? ORDER BY id DESC LIMIT 1', (cid,)).fetchone()
                if not prev:
                    raise ValueError('No existing NOC record found for renewal.')
                conn.execute("INSERT INTO renewal_applications (application_id, customer_id, previous_noc_id, status) VALUES (?, ?, ?, 'Submitted')", (app_id, cid, prev['id']))
        if next_st in ('Application Submitted', 'Under Document Verification'):
            app_row = _fetch_app_ctx(conn, app_id, cid)
            ev, ttl, bod, adm_msg, aud = ('corrected_documents_resubmitted', f'Corrected Documents Resubmitted ({app_id})', f'Corrected documents for application {app_id} ({est_name}) were resubmitted for Headquarters verification.', f'Customer {cid} resubmitted corrected documents for application {app_id} ({est_name}).', 'CORRECTED_DOCUMENTS_RESUBMITTED') if is_resub else ('application_submitted', f'Fire NOC Application Submitted ({app_id})', f'Application {app_id} for {est_name} has been submitted for verification.', f"Customer {cid} submitted {'renewal ' if app_type == 'renewal' else ''}application {app_id} for {est_name}.", 'APPLICATION_SUBMITTED')
            _notify_app_templated(conn, app_row, ev, 'application', ttl, bod, user_id=user['id'])
            notify_all_admins(conn, cid, 'Corrected Documents Resubmitted' if is_resub else 'New Application Received', adm_msg, 'application')
            log_audit(conn, user['id'], 'customer', aud, 'application', app_id, cid, f'{aud} ({app_type})')
        else:
            log_audit(conn, user['id'], 'customer', 'APPLICATION_DRAFT_SAVED', 'application', app_id, cid, 'Saved application draft')
    return {'applicationId': app_id, 'status': next_st}


def upload_application_document(auth_user: dict[str, Any], application_id: str, category: str, file_name: str, mime_type: str, raw_bytes: bytes, *, allow_any: bool = True, allow_video: bool = False) -> dict[str, Any]:
    user = require_role(auth_user, 'customer'); cid = user['customerId']
    with db_transaction() as conn:
        app_row = conn.execute('SELECT status FROM applications WHERE id=? AND customer_id=?', (application_id, cid)).fetchone()
        if not app_row:
            raise LookupError('Application not found.')
        if app_row['status'] in ('Rejected', 'NOC Issued', 'NOC Approved', 'NOC Issuance Rejected', 'Pending Final Headquarters Approval'):
            raise ValueError('Documents cannot be uploaded in the current application stage.')
        saved = save_uploaded_file(file_name, mime_type, raw_bytes, allow_video=allow_video, allow_any=allow_any)
        did = int(conn.execute("INSERT INTO application_documents (application_id, customer_id, category, file_name, mime_type, file_size, storage_path, status) VALUES (?, ?, ?, ?, ?, ?, ?, 'Uploaded')", (application_id, cid, category, saved['safeFileName'], mime_type or 'application/octet-stream', saved['fileSize'], saved['storageName'])).lastrowid)
        log_audit(conn, user['id'], 'customer', 'DOCUMENT_UPLOADED', 'document', str(did), cid, f"Uploaded {saved['safeFileName']} under {category}")
    return {'id': did, 'fileName': saved['safeFileName']}


def resubmit_corrected_documents(auth_user: dict[str, Any], application_id: str) -> None:
    user = require_role(auth_user, 'customer'); cid = user['customerId']
    with db_transaction() as conn:
        app_row = _fetch_app_ctx(conn, application_id, cid)
        if app_row['status'] != 'Document Corrections Required':
            raise ValueError('Only applications awaiting Document Corrections Required can be resubmitted.')
        gate = _get_application_doc_gate(conn, application_id)
        if gate['deficient']:
            raise ValueError(f"Please upload replacement document(s) for: {', '.join(sorted({d['category'] for d in gate['deficient']}))}.")
        if gate['total'] == 0:
            raise ValueError('Upload at least one document before resubmitting.')
        _sync_application_status(conn, application_id, 'Under Document Verification')
        _notify_app_templated(conn, app_row, 'corrected_documents_resubmitted', 'application', f'Corrected Documents Resubmitted ({application_id})', f"Corrected documents for application {application_id} ({app_row['establishment_name']}) have been sent back to Headquarters for verification.", user_id=user['id'])
        notify_all_admins(conn, cid, 'Corrected Documents Ready for Review', f"Customer {cid} resubmitted corrected documents for {application_id} ({app_row['establishment_name']}).", 'application')
        log_audit(conn, user['id'], 'customer', 'CORRECTED_DOCUMENTS_RESUBMITTED', 'application', application_id, cid, 'Resubmitted corrected documents for HQ review')


def get_available_slots(auth_user: dict[str, Any], slot_date: str, activity_type: str = 'physical_inspection') -> list[dict[str, Any]]:
    require_role(auth_user, 'customer', 'officer', 'admin')
    conn = get_connection()
    try:
        taken = {r['slot_time'] for r in conn.execute("SELECT slot_time FROM appointments WHERE slot_date=? AND activity_type=? AND status='Scheduled'", (slot_date, 'physical_inspection' if activity_type == 'physical_inspection' else 'hq_verification')).fetchall()}
        return [{'time': s, 'available': s not in taken} for s in STANDARD_SLOTS]
    finally:
        conn.close()


def book_appointment(auth_user: dict[str, Any], application_id: str, activity_type: str, slot_date: str, slot_time: str = '', *, inspection_stage: int = 1) -> int:
    user = require_role(auth_user, 'customer'); cid = user['customerId']
    if activity_type != 'physical_inspection':
        raise ValueError('Headquarters verifies documents online; only Physical Verification appointments can be booked.')
    if inspection_stage not in (1, 2):
        raise ValueError('Inspection stage must be 1 (Initial Site Assessment) or 2 (Practical Fire Safety Trial).')
    if not application_id or not slot_date:
        raise ValueError('Application and date are required.')
    with db_transaction() as conn:
        app_row = _fetch_app_ctx(conn, application_id, cid)
        if not _get_application_doc_gate(conn, application_id)['all_verified']:
            raise ValueError('Physical verification booking is locked until Headquarters verifies all submitted documents.')
        if inspection_stage == 1:
            if app_row['status'] not in ('Documents Verified', 'Physical Verification Pending', 'First Inspection Corrections Required'):
                raise ValueError('First Physical Inspection booking is only open after document verification and before Stage 1 completion.')
        else:
            if not _get_two_stage_verification_state(conn, application_id)['secondInspectionUnlocked']:
                raise ValueError('Second Physical Inspection is unlocked once First Physical Inspection is completed.')
            if app_row['status'] not in ('First Inspection Report Submitted', 'Equipment Installation Pending', 'Readiness & Training Verification Pending', 'Second Inspection Pending', 'Second Inspection Corrections Required'):
                raise ValueError(f"Second Physical Inspection cannot be booked in status '{app_row['status']}'.")
        if conn.execute("SELECT id FROM appointments WHERE application_id=? AND activity_type='physical_inspection' AND inspection_stage=? AND status='Scheduled'", (application_id, inspection_stage)).fetchone():
            raise ValueError(f'A scheduled Stage {inspection_stage} Physical Inspection already exists for this application.')
        if not str(slot_time or '').strip():
            taken = {r['slot_time'] for r in conn.execute("SELECT slot_time FROM appointments WHERE slot_date=? AND activity_type='physical_inspection' AND status='Scheduled'", (slot_date,)).fetchall()}
            slot_time = next((s for s in STANDARD_SLOTS if s not in taken), f'Slot-{int(time.time()) % 10000}')
        elif conn.execute("SELECT id FROM appointments WHERE slot_date=? AND slot_time=? AND activity_type='physical_inspection' AND status='Scheduled'", (slot_date, slot_time)).fetchone():
            raise ValueError('This time slot is already booked. Please choose another slot.')
        assigned = conn.execute("SELECT officer_id FROM officer_assignments WHERE customer_id=? AND application_id=? AND assignment_type='inspection' ORDER BY id DESC LIMIT 1", (cid, application_id)).fetchone()
        off_id = assigned['officer_id'] if assigned else None
        appt_id = int(conn.execute("INSERT INTO appointments (customer_id, application_id, activity_type, inspection_stage, slot_date, slot_time, status, officer_id) VALUES (?, ?, 'physical_inspection', ?, ?, ?, 'Scheduled', ?)", (cid, application_id, inspection_stage, slot_date, slot_time, off_id)).lastrowid)
        _sync_application_status(conn, application_id, 'Physical Appointment Booked' if inspection_stage == 1 else 'Second Appointment Booked')
        if off_id:
            ex_i = conn.execute("SELECT id FROM inspections WHERE application_id=? AND inspection_stage=? AND status='Scheduled'", (application_id, inspection_stage)).fetchone()
            if ex_i:
                conn.execute('UPDATE inspections SET appointment_id=?, scheduled_date=? WHERE id=?', (appt_id, slot_date, ex_i['id']))
            else:
                conn.execute("INSERT INTO inspections (customer_id, application_id, appointment_id, officer_id, inspection_stage, scheduled_date, status) VALUES (?, ?, ?, ?, ?, ?, 'Scheduled')", (cid, application_id, appt_id, off_id, inspection_stage, slot_date))
            ou = conn.execute('SELECT user_id FROM officers WHERE id=?', (off_id,)).fetchone()
            if ou:
                create_notification(conn, ou['user_id'], cid, f'Stage {inspection_stage} Inspection Applied', f'Customer {cid} applied for Stage {inspection_stage} inspection on {slot_date} for {application_id}.', 'appointment', 'in_app')
        ev_key = 'physical_appointment_confirmed' if inspection_stage == 1 else 'second_appointment_confirmed'
        _notify_app_templated(conn, app_row, ev_key, 'appointment', f'Stage {inspection_stage} Physical Inspection Applied ({application_id})', f'Stage {inspection_stage} Physical Inspection for {application_id} applied for {slot_date}.', extra_ctx={'slot_date': slot_date, 'slot_time': slot_time}, user_id=user['id'])
        notify_all_admins(conn, cid, f'Stage {inspection_stage} Physical Inspection Applied', f'Customer {cid} applied for Stage {inspection_stage} physical inspection for {application_id} on {slot_date}.', 'appointment')
        log_audit(conn, user['id'], 'customer', 'APPOINTMENT_BOOKED', 'appointment', str(appt_id), cid, f'Stage {inspection_stage} Physical Verification on {slot_date} {slot_time}')
    return appt_id


def _next_equipment_id(conn: sqlite3.Connection) -> str:
    used = {r['id'] for r in conn.execute('SELECT id FROM equipment').fetchall()}
    eq_num = 1001 + len(used)
    while f'EQ-{eq_num}' in used:
        eq_num += 1
    return f'EQ-{eq_num}'


def _insert_verified_equipment(conn: sqlite3.Connection, *, customer_id: str, establishment_id: int, actor_user_id: int, name: str, category: str, quantity: int, installation_date: str, expiry_date: str, document_note: str = '', verified: bool = True, replacing_equipment_id: str | None = None) -> str:
    eq_id = _next_equipment_id(conn)
    init_st = 'Replacement Required' if (replacing_equipment_id and not verified) else 'Active'
    cond = 'Verified Good' if verified else 'Pending Verification'
    insp_d = iso_date_offset(0) if verified else None
    conn.execute("INSERT INTO equipment (id, customer_id, establishment_id, name, category, quantity, installation_date, expiry_date, last_inspection_date, condition, status, document_note) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (eq_id, customer_id, establishment_id, name.strip(), category.strip(), int(quantity), installation_date, expiry_date, insp_d, cond, init_st, document_note or ''))
    act = 'Officer Added & Verified Replacement' if replacing_equipment_id else ('Officer Added & Verified Equipment' if verified else 'Officer Added Equipment (Verification Pending)')
    note = f'Replacement for {replacing_equipment_id}. {document_note or ""}'.strip() if replacing_equipment_id else (document_note or '')
    conn.execute('INSERT INTO equipment_history (equipment_id, customer_id, action, previous_status, new_status, notes, acted_by) VALUES (?, ?, ?, NULL, ?, ?, ?)', (eq_id, customer_id, act, init_st, note, actor_user_id))
    if replacing_equipment_id:
        if verified:
            conn.execute("UPDATE equipment SET replaced_by_id=?, replacement_date=?, status='Replaced' WHERE id=? AND customer_id=?", (eq_id, installation_date, replacing_equipment_id, customer_id))
        else:
            conn.execute('UPDATE equipment SET replaced_by_id=?, replacement_date=? WHERE id=? AND customer_id=?', (eq_id, installation_date, replacing_equipment_id, customer_id))
    return eq_id


def register_equipment(auth_user: dict[str, Any], *, customer_id: str = '', name: str, category: str, quantity: int, installation_date: str, expiry_date: str, document_note: str = '', establishment_id: int | None = None, replacing_equipment_id: str | None = None, verified: bool = True) -> str:
    user = require_role(auth_user, 'officer')
    cid = str(customer_id or '').strip()
    if not cid:
        raise ValueError('Customer ID is required.')
    if not name or not category or not quantity or int(quantity) <= 0 or not installation_date or not expiry_date:
        raise ValueError('Name, category, positive quantity, installation date, and expiry date are required.')
    with db_transaction() as conn:
        if not can_access_customer_record(conn, user, cid):
            raise PermissionError('Only the assigned Investigating Officer can add and verify equipment for this owner.')
        cust = conn.execute('SELECT user_id FROM customers WHERE id=?', (cid,)).fetchone()
        if not cust:
            raise LookupError('Customer not found.')
        est_id = establishment_id
        if not est_id:
            est = conn.execute('SELECT id FROM establishments WHERE customer_id=? ORDER BY id DESC LIMIT 1', (cid,)).fetchone()
            if not est:
                raise ValueError('Customer must have an establishment before adding equipment.')
            est_id = int(est['id'])
        eq_id = _insert_verified_equipment(conn, customer_id=cid, establishment_id=est_id, actor_user_id=user['id'], name=name, category=category, quantity=int(quantity), installation_date=installation_date, expiry_date=expiry_date, document_note=document_note, verified=verified, replacing_equipment_id=replacing_equipment_id)
        create_notification(conn, cust['user_id'], cid, f'Equipment Added & Verified ({eq_id})', f"Investigating Officer added {name.strip()} (Qty {int(quantity)}) — {'Verified' if verified else 'Pending Verification'}.", 'equipment', 'in_app')
        notify_all_admins(conn, cid, f'Officer Added Equipment ({eq_id})', f"Investigating Officer {user['name']} added & verified {name.strip()} (x{int(quantity)}) for {cid}.", 'equipment')
        log_audit(conn, user['id'], 'officer', 'EQUIPMENT_REGISTERED', 'equipment', eq_id, cid, f'Officer registered {name} (verified={verified})')
    return eq_id


def report_equipment_status(auth_user: dict[str, Any], equipment_id: str, report_type: str, notes: str = '', quantity_affected: int | None = None, event_date: str | None = None) -> str:
    user = require_role(auth_user, 'customer'); cid = user['customerId']
    new_st = {'usage': 'Used', 'damage': 'Damaged', 'expiry': 'Expired', 'replacement_required': 'Replacement Required'}.get(report_type)
    if not new_st:
        raise ValueError('Valid reportType (usage, damage, expiry, replacement_required) is required.')
    with db_transaction() as conn:
        eq = conn.execute('SELECT * FROM equipment WHERE id=? AND customer_id=?', (equipment_id, cid)).fetchone()
        if not eq:
            raise LookupError('Equipment record not found.')
        conn.execute('UPDATE equipment SET status=?, condition=? WHERE id=?', (new_st, new_st, equipment_id))
        conn.execute('INSERT INTO equipment_history (equipment_id, customer_id, action, previous_status, new_status, notes, acted_by) VALUES (?, ?, ?, ?, ?, ?, ?)', (equipment_id, cid, f'Reported {new_st}', eq['status'], new_st, f"Date: {event_date or iso_date_offset(0)}. Qty affected: {quantity_affected or eq['quantity']}. {notes or ''}", user['id']))
        create_notification(conn, user['id'], cid, 'Equipment Replacement Required', f"{eq['name']} ({equipment_id}) marked as {new_st}. Submit replacement details to restore compliance.", 'equipment', 'in_app')
        notify_all_admins(conn, cid, f'Customer Reported Equipment {new_st}', f"Customer {cid} reported {eq['name']} ({equipment_id}) as {new_st}. Replacement verification pending.", 'equipment')
        log_audit(conn, user['id'], 'customer', 'EQUIPMENT_STATUS_REPORTED', 'equipment', equipment_id, cid, f'Marked {new_st}: {notes or ""}')
    return new_st


def submit_corrective_action(auth_user: dict[str, Any], violation_id: int, submission_notes: str, file_name: str | None = None, mime_type: str | None = None, raw_bytes: bytes | None = None) -> None:
    user = require_role(auth_user, 'customer'); cid = user['customerId']
    if not submission_notes:
        raise ValueError('Corrective action details are required.')
    saved = save_uploaded_file(file_name, mime_type or '', raw_bytes) if (file_name and raw_bytes is not None) else None
    with db_transaction() as conn:
        viol = conn.execute('SELECT * FROM violations WHERE id=? AND customer_id=?', (violation_id, cid)).fetchone()
        if not viol:
            raise LookupError('Violation record not found.')
        conn.execute('INSERT INTO corrective_actions (violation_id, customer_id, submission_notes, evidence_file_name, evidence_storage_path) VALUES (?, ?, ?, ?, ?)', (violation_id, cid, submission_notes, saved['safeFileName'] if saved else '', saved['storageName'] if saved else ''))
        conn.execute("UPDATE violations SET status='Verification Pending' WHERE id=?", (violation_id,))
        ou = conn.execute('SELECT user_id FROM officers WHERE id=?', (viol['officer_id'],)).fetchone()
        if ou:
            create_notification(conn, ou['user_id'], cid, 'Corrective Action Evidence Submitted', f'Customer {cid} submitted corrective action evidence for Violation #{violation_id}.', 'violation', 'in_app')
        notify_all_admins(conn, cid, 'Corrective Action Pending Verification', f'Customer {cid} submitted correction for Violation #{violation_id}.', 'violation')
        log_audit(conn, user['id'], 'customer', 'CORRECTIVE_ACTION_SUBMITTED', 'violation', str(violation_id), cid, submission_notes)


def pay_penalty(auth_user: dict[str, Any], penalty_id: int, method: str = 'Online Treasury Portal', reference_number: str | None = None) -> str:
    user = require_role(auth_user, 'customer'); cid = user['customerId']
    ref = reference_number or f'PAY-{int(time.time() * 1000)}'
    with db_transaction() as conn:
        pen = conn.execute('SELECT * FROM penalties WHERE id=? AND customer_id=?', (penalty_id, cid)).fetchone()
        if not pen:
            raise LookupError('Penalty record not found.')
        if pen['status'] == 'Paid':
            raise ValueError('Penalty is already paid.')
        conn.execute("INSERT INTO payments (penalty_id, customer_id, amount, method, reference_number, status, recorded_by) VALUES (?, ?, ?, ?, ?, 'Completed', ?)", (penalty_id, cid, pen['amount'], method, ref, user['id']))
        conn.execute("UPDATE penalties SET status='Paid' WHERE id=?", (penalty_id,))
        notify_all_admins(conn, cid, 'Penalty Payment Recorded', f"Customer {cid} paid penalty #{penalty_id} ({pen['amount']}) ref {ref}.", 'enforcement')
        log_audit(conn, user['id'], 'customer', 'PENALTY_PAID', 'penalty', str(penalty_id), cid, f"Paid {pen['amount']} via {method} ({ref})")
    return ref


# ==================== ADMIN & OFFICER PORTAL ====================

def list_officers(auth_user: dict[str, Any]) -> list[dict[str, Any]]:
    require_role(auth_user, 'admin', 'officer')
    conn = get_connection()
    try:
        return rows_to_dicts(conn.execute('SELECT * FROM officers WHERE active=1 ORDER BY name').fetchall())
    finally:
        conn.close()


def create_officer(auth_user: dict[str, Any], *, name: str, email: str, phone: str, badge_number: str, designation: str, zone: str, password: str) -> str:
    user = require_role(auth_user, 'admin')
    if not name or not email or not badge_number or not designation or not zone or not password or len(password) < 6:
        raise ValueError('Name, email, badge number, designation, zone, and password (min 6 chars) are required.')
    norm = email.strip().lower()
    with db_transaction() as conn:
        if conn.execute('SELECT id FROM users WHERE email=?', (norm,)).fetchone():
            raise ValueError('An account with this email already exists.')
        if conn.execute('SELECT id FROM officers WHERE badge_number=?', (badge_number.strip(),)).fetchone():
            raise ValueError('An officer with this badge number already exists.')
        uid = int(conn.execute("INSERT INTO users (email, password_hash, role, name, phone) VALUES (?, ?, 'officer', ?, ?)", (norm, hash_password(password), name.strip(), (phone or '').strip())).lastrowid)
        max_num = 100
        for o in conn.execute('SELECT id FROM officers').fetchall():
            try:
                max_num = max(max_num, int(o['id'].replace('OFF-', '')))
            except ValueError:
                pass
        off_id = f'OFF-{max_num + 1}'
        conn.execute('INSERT INTO officers (id, user_id, badge_number, name, designation, email, phone, zone) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', (off_id, uid, badge_number.strip(), name.strip(), designation.strip(), norm, (phone or '').strip(), zone.strip()))
        log_audit(conn, user['id'], 'admin', 'OFFICER_CREATED', 'officer', off_id, None, f'Created officer {name} ({badge_number})')
    return off_id


def get_portal_dashboard(auth_user: dict[str, Any]) -> dict[str, Any]:
    user = require_role(auth_user, 'admin', 'officer')
    with db_transaction() as wconn:
        sync_expired_nocs(wconn)
    is_off, off_id = user['role'] == 'officer', user.get('officerId')
    scope, params = (f'customer_id IN ({_OFFICER_CUSTOMER_SCOPE})', (off_id,) * 4) if is_off else ('1=1', ())
    conn = get_connection()
    try:
        cnt = lambda tbl, ext='1=1': int(conn.execute(f'SELECT COUNT(*) as c FROM {tbl} WHERE {scope} AND {ext}', params).fetchone()['c'])
        tot_cust = int(conn.execute(f'SELECT COUNT(DISTINCT customer_id) as c FROM ({_OFFICER_CUSTOMER_SCOPE})' if is_off else 'SELECT COUNT(*) as c FROM customers', params).fetchone()['c'])
        p_app = "status IN ('Application Submitted','Under Document Verification','Document Corrections Required','Documents Verified','Physical Verification Pending','Physical Appointment Booked','First Inspection Report Submitted','First Inspection Corrections Required','Equipment Installation Pending','Readiness & Training Verification Pending','Second Inspection Pending','Second Appointment Booked','Physical Inspection Completed','Final Inspection Report Submitted','Final Inspection Approved','Pending Final Headquarters Approval')"
        p_phys = "status IN ('Documents Verified','Physical Verification Pending','Physical Appointment Booked','First Inspection Report Submitted','First Inspection Corrections Required','Equipment Installation Pending','Readiness & Training Verification Pending','Second Inspection Pending','Second Appointment Booked','Final Inspection Report Submitted')"
        stats = {
            'totalCustomers': tot_cust, 'totalApplications': cnt('applications', "status != 'Draft'"), 'pendingApplications': cnt('applications', p_app),
            'approvedNocs': cnt('applications', "status IN ('NOC Approved','NOC Issued')"), 'rejectedApplications': cnt('applications', "status IN ('Rejected','NOC Issuance Rejected','Final Inspection Rejected')"),
            'upcomingInspections': cnt('inspections', "status='Scheduled'"), 'pendingPhysicalVerifications': cnt('applications', p_phys),
            'activeNocs': cnt('noc_records', "status='Active'"), 'expiringNocs': cnt('noc_records', "status='Expiring Soon'"), 'expiredNocs': cnt('noc_records', "status='Expired'"),
            'equipmentReplacements': cnt('equipment', "status IN ('Used','Damaged','Expired','Replacement Required')"),
            'pendingFollowUps': cnt('follow_ups', "status IN ('Pending','Overdue','Scheduled')"), 'openEnforcementCases': cnt('enforcement_cases', "status NOT IN ('Resolved','Closed')"),
        }
        return {
            'stats': stats,
            'appBreakdown': rows_to_dicts(conn.execute(f"SELECT status, COUNT(*) as count FROM applications WHERE {scope} AND status != 'Draft' GROUP BY status", params).fetchall()),
            'nocBreakdown': rows_to_dicts(conn.execute(f'SELECT status, COUNT(*) as count FROM noc_records WHERE {scope} GROUP BY status', params).fetchall()),
        }
    finally:
        conn.close()


def list_portal_customers(auth_user: dict[str, Any]) -> list[dict[str, Any]]:
    user = require_role(auth_user, 'admin', 'officer')
    is_off, off_id = user['role'] == 'officer', user.get('officerId')
    conn = get_connection()
    try:
        sql = (
            'SELECT c.*, (SELECT e.name FROM establishments e WHERE e.customer_id=c.id ORDER BY e.id DESC LIMIT 1) as establishment_name, '
            '(SELECT e.address FROM establishments e WHERE e.customer_id=c.id ORDER BY e.id DESC LIMIT 1) as establishment_address, '
            '(SELECT n.noc_number FROM noc_records n WHERE n.customer_id=c.id ORDER BY n.id DESC LIMIT 1) as current_noc_number, '
            '(SELECT n.status FROM noc_records n WHERE n.customer_id=c.id ORDER BY n.id DESC LIMIT 1) as current_noc_status, '
            '(SELECT n.expiry_date FROM noc_records n WHERE n.customer_id=c.id ORDER BY n.id DESC LIMIT 1) as noc_expiry_date, '
            '(SELECT a.status FROM applications a WHERE a.customer_id=c.id ORDER BY a.id DESC LIMIT 1) as latest_application_status, '
            '(SELECT o.name FROM officer_assignments oa JOIN officers o ON o.id=oa.officer_id WHERE oa.customer_id=c.id ORDER BY oa.id DESC LIMIT 1) as assigned_officer_name '
            f"FROM customers c {f'WHERE c.id IN ({_OFFICER_CUSTOMER_SCOPE})' if is_off else ''} ORDER BY c.id ASC"
        )
        return rows_to_dicts(conn.execute(sql, (off_id,) * 4 if is_off else ()).fetchall())
    finally:
        conn.close()


def _attach_inspection_two_stage_details(conn: sqlite3.Connection, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rules_cfg = _get_two_stage_rules(conn)
    for r in rows:
        r['checklistFindings'] = rows_to_dicts(conn.execute('SELECT * FROM inspection_findings WHERE report_id=?', (r['report_id'],)).fetchall()) if r.get('report_id') else []
        r['firstReport'] = row_to_dict(conn.execute('SELECT fr.*, hq.name as hq_reviewer_name FROM first_inspection_reports fr LEFT JOIN users hq ON hq.id=fr.hq_reviewed_by WHERE fr.inspection_id=?', (r['id'],)).fetchone())
        r['finalReport'] = row_to_dict(conn.execute('SELECT fn.*, hq.name as hq_reviewer_name FROM final_inspection_reports fn LEFT JOIN users hq ON hq.id=fn.hq_reviewed_by WHERE fn.inspection_id=?', (r['id'],)).fetchone())
        r['recommendations'] = rows_to_dicts(conn.execute('SELECT * FROM equipment_recommendations WHERE application_id=? ORDER BY id ASC', (r['application_id'],)).fetchall()) if r.get('application_id') else []
        r['evidence'] = rows_to_dicts(conn.execute('SELECT * FROM inspection_evidence WHERE application_id=? ORDER BY id DESC', (r['application_id'],)).fetchall()) if r.get('application_id') else []
        tr_rows = rows_to_dicts(conn.execute('SELECT tr.*, v.name as verifier_name, v.role as verifier_role FROM fire_safety_training_records tr LEFT JOIN users v ON v.id=tr.verified_by WHERE tr.application_id=? ORDER BY tr.id DESC', (r['application_id'],)).fetchall()) if r.get('application_id') else []
        r['trainingRecords'] = tr_rows
        ver_cnt = sum(1 for tr in tr_rows if tr['completion_status'] == 'Verified' and float(tr['training_percentage']) >= rules_cfg['minPercentage'] and (not rules_cfg['certificateRequired'] or bool(tr['evidence_storage_path']) or tr.get('verifier_role') == 'officer'))
        r['trainingSatisfied'] = (not rules_cfg['trainingRequired']) or (ver_cnt >= rules_cfg['minPersonnel'])
        r['appointments'] = rows_to_dicts(conn.execute("SELECT ap.*, o.name as officer_name FROM appointments ap LEFT JOIN officers o ON o.id=ap.officer_id WHERE ap.application_id=? AND ap.activity_type='physical_inspection' ORDER BY ap.inspection_stage ASC, ap.id DESC", (r['application_id'],)).fetchall()) if r.get('application_id') else []
    return rows


def get_customer_profile_360(auth_user: dict[str, Any], customer_id: str) -> dict[str, Any]:
    user = require_role(auth_user, 'admin', 'officer')
    conn = get_connection()
    try:
        if not can_access_customer_record(conn, user, customer_id):
            raise PermissionError('Access restricted to assigned customers.')
        customer = row_to_dict(conn.execute('SELECT * FROM customers WHERE id=?', (customer_id,)).fetchone())
        if not customer:
            raise LookupError('Customer not found.')
        return {
            **_load_shared_customer_bundle(conn, customer_id, for_customer=False),
            'customer': customer,
            'documents': rows_to_dicts(conn.execute('SELECT * FROM application_documents WHERE customer_id=? ORDER BY id DESC', (customer_id,)).fetchall()),
            'assignments': rows_to_dicts(conn.execute('SELECT oa.*, o.name as officer_name, o.badge_number, o.designation FROM officer_assignments oa JOIN officers o ON o.id=oa.officer_id WHERE oa.customer_id=? ORDER BY oa.id DESC', (customer_id,)).fetchall()),
            'followUps': rows_to_dicts(conn.execute('SELECT f.*, o.name as officer_name, fr.id as report_id, fr.equipment_used, fr.equipment_functional, fr.equipment_expired, fr.replacement_required, fr.new_equipment_installed, fr.violations_exist, fr.observations, fr.admin_reviewed, fr.admin_remarks, fr.submitted_at FROM follow_ups f LEFT JOIN officers o ON o.id=f.officer_id LEFT JOIN follow_up_reports fr ON fr.follow_up_id=f.id WHERE f.customer_id=? ORDER BY f.id DESC', (customer_id,)).fetchall()),
            'renewals': rows_to_dicts(conn.execute('SELECT r.*, a.status as application_status, prev.noc_number as previous_noc_number, nxt.noc_number as new_noc_number FROM renewal_applications r JOIN applications a ON a.id=r.application_id JOIN noc_records prev ON prev.id=r.previous_noc_id LEFT JOIN noc_records nxt ON nxt.id=r.new_noc_id WHERE r.customer_id=? ORDER BY r.id DESC', (customer_id,)).fetchall()),
            'enforcementCases': rows_to_dicts(conn.execute('SELECT ec.*, o.name as officer_name FROM enforcement_cases ec LEFT JOIN officers o ON o.id=ec.officer_id WHERE ec.customer_id=? ORDER BY ec.created_at DESC', (customer_id,)).fetchall()),
        }
    finally:
        conn.close()


def list_portal_applications(auth_user: dict[str, Any]) -> list[dict[str, Any]]:
    user = require_role(auth_user, 'admin', 'officer')
    is_off, off_id = user['role'] == 'officer', user.get('officerId')
    conn = get_connection()
    try:
        sql = (
            'SELECT a.*, c.full_name as customer_name, c.email as customer_email, c.phone as customer_phone, '
            'e.name as establishment_name, e.address as establishment_address, e.building_type, e.building_usage, e.area_sqft, e.floors, e.occupancy_count, e.safety_arrangements, '
            'r.id as renewal_id, r.previous_noc_id, dv.name as doc_verifier_name, ni.name as noc_initiator_name, hq.name as hq_reviewer_name, '
            '(SELECT i.id FROM inspections i WHERE i.application_id=a.id ORDER BY i.id DESC LIMIT 1) as latest_inspection_id, '
            '(SELECT i.status FROM inspections i WHERE i.application_id=a.id ORDER BY i.id DESC LIMIT 1) as latest_inspection_status, '
            '(SELECT ir.id FROM inspections i JOIN inspection_reports ir ON ir.inspection_id=i.id WHERE i.application_id=a.id ORDER BY i.id DESC LIMIT 1) as latest_inspection_report_id '
            'FROM applications a JOIN customers c ON c.id=a.customer_id JOIN establishments e ON e.id=a.establishment_id '
            'LEFT JOIN renewal_applications r ON r.application_id=a.id LEFT JOIN users dv ON dv.id=a.doc_verified_by '
            'LEFT JOIN users ni ON ni.id=a.noc_initiated_by LEFT JOIN users hq ON hq.id=a.hq_reviewed_by '
            f"WHERE a.status != 'Draft' {'AND a.customer_id IN (SELECT customer_id FROM officer_assignments WHERE officer_id=? UNION SELECT customer_id FROM inspections WHERE officer_id=?)' if is_off else ''} ORDER BY a.updated_at DESC"
        )
        rows = rows_to_dicts(conn.execute(sql, (off_id, off_id) if is_off else ()).fetchall())
        for row in rows:
            gate, state = _get_application_doc_gate(conn, row['id']), _get_two_stage_verification_state(conn, row['id'])
            row.update({
                'doc_total': gate['total'], 'doc_pending': len(gate['pending']), 'doc_verified': len(gate['verified']),
                'doc_deficient': len(gate['deficient']), 'all_docs_verified': gate['all_verified'], 'docs': gate['docs'], 'two_stage': state,
                'eligible_for_noc_initiation': state['eligibleForNocInitiation'],
                'stage1_hq_status': state['firstReport']['hq_status'] if state['firstReport'] else None,
                'stage2_hq_status': state['finalReport']['hq_status'] if state['finalReport'] else None,
            })
        return rows
    finally:
        conn.close()


def list_application_documents(auth_user: dict[str, Any], application_id: str) -> list[dict[str, Any]]:
    user = require_role(auth_user, 'customer', 'admin', 'officer')
    conn = get_connection()
    try:
        app_row = conn.execute('SELECT customer_id FROM applications WHERE id=?', (application_id,)).fetchone()
        if not app_row:
            raise LookupError('Application not found.')
        if not can_access_customer_record(conn, user, app_row['customer_id']):
            raise PermissionError('Access denied to this application.')
        return rows_to_dicts(conn.execute('SELECT id, application_id, customer_id, category, file_name, mime_type, file_size, status, reviewer_note, uploaded_at FROM application_documents WHERE application_id=? ORDER BY id DESC', (application_id,)).fetchall())
    finally:
        conn.close()


def start_document_review(auth_user: dict[str, Any], app_id: str) -> None:
    user = require_role(auth_user, 'admin')
    with db_transaction() as conn:
        app_row = conn.execute('SELECT id, status, type, customer_id FROM applications WHERE id=?', (app_id,)).fetchone()
        if not app_row:
            raise LookupError('Application not found.')
        if app_row['status'] == 'Application Submitted':
            _sync_application_status(conn, app_id, 'Under Document Verification')
            log_audit(conn, user['id'], 'admin', 'DOCUMENT_REVIEW_STARTED', 'application', app_id, app_row['customer_id'], 'Opened for Headquarters document verification')


def review_application_document(auth_user: dict[str, Any], doc_id: int, status: str, reviewer_note: str = '') -> None:
    user = require_role(auth_user, 'admin')
    if status not in ('Uploaded', 'Verified', 'Deficient'):
        raise ValueError('Invalid document status.')
    with db_transaction() as conn:
        doc = conn.execute('SELECT d.*, c.user_id as customer_user_id, c.full_name as customer_name, e.name as establishment_name, a.status as app_status FROM application_documents d JOIN customers c ON c.id=d.customer_id JOIN applications a ON a.id=d.application_id JOIN establishments e ON e.id=a.establishment_id WHERE d.id=?', (doc_id,)).fetchone()
        if not doc:
            raise LookupError('Document not found.')
        if doc['app_status'] in _LOCKED_DOC_STATUSES:
            raise ValueError('Document verification cannot be modified after NOC issuance review has started.')
        note_clean = str(reviewer_note or '').strip()
        conn.execute('UPDATE application_documents SET status=?, reviewer_note=? WHERE id=?', (status, note_clean, doc_id))
        if status == 'Deficient':
            if doc['app_status'] in ('Documents Verified', 'Physical Verification Pending'):
                _sync_application_status(conn, doc['application_id'], 'Document Corrections Required')
            _send_templated_notification(conn, user_id=doc['customer_user_id'], customer_id=doc['customer_id'], event_key='document_correction_requested', category='deficiency', context={'customer_id': doc['customer_id'], 'customer_name': doc['customer_name'], 'application_id': doc['application_id'], 'establishment_name': doc['establishment_name'], 'document_names': f"{doc['category']} ({doc['file_name']})", 'remarks': note_clean or 'Please upload a corrected document.'}, fallback_title=f"Document Corrections Required ({doc['application_id']})", fallback_body=note_clean or f"Your uploaded document ({doc['category']}) for {doc['application_id']} requires correction.")
        log_audit(conn, user['id'], 'admin', 'DOCUMENT_REVIEWED', 'document', str(doc_id), doc['customer_id'], f"Document {doc['file_name']} ({doc['application_id']}) -> {status}. {note_clean}".strip())


def headquarters_document_decision(auth_user: dict[str, Any], app_id: str, action: str, remarks: str = '', doc_reviews: list[dict[str, Any]] | None = None) -> str:
    user = require_role(auth_user, 'admin')
    if action not in ('verify_all', 'request_corrections', 'reject'):
        raise ValueError('Invalid Headquarters document review action.')
    remarks_clean = str(remarks or '').strip()
    with db_transaction() as conn:
        app_row = _fetch_app_ctx(conn, app_id)
        if app_row['status'] in _LOCKED_DOC_STATUSES:
            raise ValueError(f"Document review is locked for application in status '{app_row['status']}'.")
        for dr in doc_reviews or ():
            if dr.get('status') in ('Uploaded', 'Verified', 'Deficient'):
                conn.execute('UPDATE application_documents SET status=?, reviewer_note=? WHERE id=? AND application_id=?', (dr['status'], str(dr.get('reviewerNote') or '').strip(), int(dr['id']), app_id))
        gate, now_sql = _get_application_doc_gate(conn, app_id), utc_now_sql()
        if action == 'verify_all':
            if gate['total'] == 0:
                raise ValueError('At least one uploaded document is required before verifying documents.')
            if gate['deficient']:
                def_names = ', '.join(f"{d['category']} ({d['file_name']})" for d in gate['deficient'])
                raise ValueError(f'Cannot verify all documents while document(s) remain marked for correction: {def_names}.')
            for d in gate['pending']:
                conn.execute("UPDATE application_documents SET status='Verified' WHERE id=?", (d['id'],))
            has_sched = conn.execute("SELECT id FROM appointments WHERE application_id=? AND activity_type='physical_inspection' AND status='Scheduled'", (app_id,)).fetchone()
            next_st = 'Physical Appointment Booked' if has_sched else 'Documents Verified'
            _sync_application_status(conn, app_id, next_st, remarks=remarks_clean or 'Your application is verified. Proceed with first physical inspection submission.', extra_sets={'doc_verified_by': user['id'], 'doc_verified_at': now_sql})
            _notify_app_templated(conn, app_row, 'documents_verified', 'application', f'Application Verified ({app_id})', f'Your application {app_id} is verified. Please proceed with first physical inspection submission.', remarks=remarks_clean)
            log_audit(conn, user['id'], 'admin', 'DOCUMENTS_VERIFIED', 'application', app_id, app_row['customer_id'], f'All documents verified -> {next_st}. {remarks_clean}'.strip())
            return next_st
        if action == 'request_corrections':
            if not gate['deficient'] and not remarks_clean:
                raise ValueError('Mark at least one document for correction or provide remarks explaining the issue.')
            if not gate['deficient'] and gate['total'] > 0:
                raise ValueError('Please select at least one specific document needing correction (mark it Rejected / Deficient).')
            doc_names = ', '.join(f"{d['category']} ({d['file_name']})" for d in gate['deficient']) or 'Uploaded Documents'
            _sync_application_status(conn, app_id, 'Document Corrections Required', remarks=remarks_clean or f'Corrections required for: {doc_names}')
            _notify_app_templated(conn, app_row, 'document_correction_requested', 'deficiency', f'Document Corrections Required ({app_id})', f'Corrections requested for {doc_names}. Remarks: {remarks_clean}', extra_ctx={'document_names': doc_names}, remarks=remarks_clean or 'Please review the noted document issues and upload corrected files.')
            log_audit(conn, user['id'], 'admin', 'DOCUMENT_CORRECTIONS_REQUESTED', 'application', app_id, app_row['customer_id'], f'{doc_names}. {remarks_clean}'.strip())
            return 'Document Corrections Required'
        if not remarks_clean:
            raise ValueError('Rejection remarks are required.')
        _sync_application_status(conn, app_id, 'Rejected', remarks=remarks_clean)
        create_notification(conn, app_row['customer_user_id'], app_row['customer_id'], f'Application Rejected ({app_id})', remarks_clean, 'application', 'email')
        log_audit(conn, user['id'], 'admin', 'APPLICATION_REJECTED', 'application', app_id, app_row['customer_id'], remarks_clean)
        return 'Rejected'


def list_physical_appointments(auth_user: dict[str, Any]) -> list[dict[str, Any]]:
    user = require_role(auth_user, 'admin', 'officer'); is_off = user['role'] == 'officer'
    conn = get_connection()
    try:
        sql = (
            'SELECT ap.*, c.full_name as customer_name, c.phone as customer_phone, c.email as customer_email, '
            'a.status as application_status, a.type as application_type, e.name as establishment_name, e.address as establishment_address, '
            'e.building_type, e.building_usage, e.area_sqft, e.floors, e.occupancy_count, e.safety_arrangements, o.name as officer_name, o.designation as officer_designation, '
            "(SELECT i.id FROM inspections i WHERE i.appointment_id=ap.id OR (i.application_id=ap.application_id AND i.inspection_stage=ap.inspection_stage AND i.status='Scheduled') ORDER BY i.id DESC LIMIT 1) as inspection_id "
            'FROM appointments ap JOIN customers c ON c.id=ap.customer_id JOIN applications a ON a.id=ap.application_id JOIN establishments e ON e.id=a.establishment_id LEFT JOIN officers o ON o.id=ap.officer_id '
            f"WHERE ap.activity_type='physical_inspection' {'AND ap.officer_id=?' if is_off else ''} ORDER BY ap.slot_date DESC, ap.id DESC"
        )
        return rows_to_dicts(conn.execute(sql, (user.get('officerId'),) if is_off else ()).fetchall())
    finally:
        conn.close()


def assign_officer(auth_user: dict[str, Any], officer_id: str, customer_id: str, application_id: str | None, assignment_type: str, appointment_date: str | None = None, *, inspection_stage: int | None = None) -> None:
    user = require_role(auth_user, 'admin')
    if not officer_id or not customer_id or assignment_type not in ('inspection', 'follow_up', 'enforcement'):
        raise ValueError('Officer, customer, and valid assignment type are required.')
    sched_date = appointment_date or iso_date_offset(3)
    with db_transaction() as conn:
        officer, customer = conn.execute('SELECT * FROM officers WHERE id=?', (officer_id,)).fetchone(), conn.execute('SELECT * FROM customers WHERE id=?', (customer_id,)).fetchone()
        if not officer or not customer:
            raise LookupError('Officer or customer not found.')
        sched_appt, stage = None, inspection_stage if inspection_stage in (1, 2) else 1
        if assignment_type == 'inspection' and application_id:
            app_row = conn.execute('SELECT status FROM applications WHERE id=?', (application_id,)).fetchone()
            if not app_row:
                raise LookupError('Application not found.')
            if not _get_application_doc_gate(conn, application_id)['all_verified']:
                raise ValueError('Cannot assign a physical inspection officer until all application documents are verified by Headquarters.')
            if inspection_stage is None:
                stage = 2 if app_row['status'] in _S2_ASSIGN_STATUSES else 1
            if stage == 1 and app_row['status'] not in ('Documents Verified', 'Physical Verification Pending', 'Physical Appointment Booked', 'First Inspection Corrections Required', 'Physical Inspection Unsuccessful'):
                raise ValueError(f"Stage 1 officer assignment is not valid in status '{app_row['status']}'.")
            if stage == 2:
                if not _get_two_stage_verification_state(conn, application_id)['secondInspectionUnlocked']:
                    raise ValueError('Cannot assign Stage 2 officer until Stage 1 is approved, equipment readiness is verified, and trainee certificate is verified.')
                if app_row['status'] not in _S2_ASSIGN_STATUSES:
                    raise ValueError(f"Stage 2 officer assignment is not valid in status '{app_row['status']}'.")
            sched_appt = conn.execute("SELECT id, slot_date FROM appointments WHERE application_id=? AND activity_type='physical_inspection' AND inspection_stage=? AND status='Scheduled' ORDER BY id DESC LIMIT 1", (application_id, stage)).fetchone()
            if sched_appt and not appointment_date:
                sched_date = sched_appt['slot_date']
        conn.execute("INSERT INTO officer_assignments (officer_id, customer_id, application_id, assignment_type, assigned_by, appointment_date, status) VALUES (?, ?, ?, ?, ?, ?, 'Assigned')", (officer_id, customer_id, application_id or None, assignment_type, user['id'], sched_date))
        if assignment_type == 'inspection':
            ex_i = conn.execute("SELECT id FROM inspections WHERE application_id=? AND inspection_stage=? AND status='Scheduled' ORDER BY id DESC LIMIT 1", (application_id, stage)).fetchone() if application_id else None
            if ex_i:
                conn.execute('UPDATE inspections SET officer_id=?, scheduled_date=?, appointment_id=COALESCE(appointment_id, ?) WHERE id=?', (officer_id, sched_date, sched_appt['id'] if sched_appt else None, ex_i['id']))
            else:
                conn.execute("INSERT INTO inspections (customer_id, application_id, appointment_id, officer_id, inspection_stage, scheduled_date, status) VALUES (?, ?, ?, ?, ?, ?, 'Scheduled')", (customer_id, application_id or None, sched_appt['id'] if sched_appt else None, officer_id, stage, sched_date))
            if application_id:
                conn.execute("UPDATE appointments SET officer_id=? WHERE application_id=? AND activity_type='physical_inspection' AND inspection_stage=? AND status='Scheduled'", (officer_id, application_id, stage))
                _sync_application_status(conn, application_id, ('Physical Appointment Booked' if sched_appt else 'Physical Verification Pending') if stage == 1 else ('Second Appointment Booked' if sched_appt else 'Second Inspection Pending'))
        elif assignment_type == 'follow_up':
            pf = conn.execute("SELECT id FROM follow_ups WHERE customer_id=? AND status != 'Completed' ORDER BY id DESC LIMIT 1", (customer_id,)).fetchone()
            if pf:
                conn.execute('UPDATE follow_ups SET officer_id=? WHERE id=?', (officer_id, pf['id']))
            else:
                conn.execute("INSERT INTO follow_ups (customer_id, officer_id, due_date, status) VALUES (?, ?, ?, 'Pending')", (customer_id, officer_id, sched_date))
        st_tag, act_lbl = (f' (Stage {stage})' if assignment_type == 'inspection' else ''), assignment_type.replace('_', ' ')
        create_notification(conn, officer['user_id'], customer_id, f'New {act_lbl}{st_tag} Assignment', f"You have been assigned to {customer['full_name']} ({customer_id}) scheduled for {sched_date}.", 'assignment', 'in_app')
        create_notification(conn, customer['user_id'], customer_id, f'Department Officer Assigned{st_tag}', f"{officer['name']} ({officer['designation']}) has been assigned for {act_lbl}{st_tag} on {sched_date}.", 'assignment', 'in_app')
        log_audit(conn, user['id'], 'admin', 'OFFICER_ASSIGNED', 'officer_assignment', officer_id, customer_id, f"Assigned {officer['name']} for {assignment_type}{st_tag}")


def list_portal_inspections(auth_user: dict[str, Any]) -> list[dict[str, Any]]:
    user = require_role(auth_user, 'admin', 'officer'); is_off = user['role'] == 'officer'
    conn = get_connection()
    try:
        sql = (
            'SELECT i.*, c.full_name as customer_name, c.phone as customer_phone, c.email as customer_email, a.status as application_status, a.type as application_type, '
            'a.applicant_name, a.contact_phone, a.contact_email, a.submitted_at as application_submitted_at, a.doc_verified_at, '
            'e.name as establishment_name, e.address as establishment_address, e.building_type, e.building_usage, e.area_sqft, e.floors, e.occupancy_count, e.safety_arrangements, '
            'o.name as officer_name, o.designation as officer_designation, ir.id as report_id, ir.inspection_date, ir.findings, ir.equipment_condition, '
            'ir.compliance_observations, ir.violations_identified, ir.recommended_actions, ir.final_remarks, ir.submitted_at '
            'FROM inspections i JOIN customers c ON c.id=i.customer_id LEFT JOIN applications a ON a.id=i.application_id '
            'LEFT JOIN establishments e ON e.id=a.establishment_id JOIN officers o ON o.id=i.officer_id LEFT JOIN inspection_reports ir ON ir.inspection_id=i.id '
            f"{'WHERE i.officer_id=?' if is_off else ''} ORDER BY i.id DESC"
        )
        return _attach_inspection_two_stage_details(conn, rows_to_dicts(conn.execute(sql, (user['officerId'],) if is_off else ()).fetchall()))
    finally:
        conn.close()


def _assert_noc_prerequisites(conn: sqlite3.Connection, app_id: str) -> dict[str, Any]:
    state, gate = _get_two_stage_verification_state(conn, app_id, for_customer=False), _get_application_doc_gate(conn, app_id)
    checks = [
        (gate['all_verified'], '1. Application documents must be verified.'),
        (bool(state['firstInspection'] and state['firstReport']), '2. First Physical Inspection must be completed.'),
        (bool(state['secondInspection'] and state['secondInspection']['status'] == 'Successful'), '3. Second Physical Inspection must be verified.'),
    ]
    missing = [msg for ok, msg in checks if not ok]
    if missing:
        raise ValueError('Cannot proceed with NOC issuance. Unmet prerequisites:\n- ' + '\n- '.join(missing))
    return state


def initiate_noc_issuance(auth_user: dict[str, Any], app_id: str, remarks: str = '') -> None:
    user = require_role(auth_user, 'admin'); r_clean = str(remarks or '').strip()
    with db_transaction() as conn:
        app_row = _fetch_app_ctx(conn, app_id)
        if app_row['status'] in ('Pending Final Headquarters Approval', 'NOC Approved', 'NOC Issued'):
            raise ValueError(f"Application is already in status '{app_row['status']}'.")
        if app_row['status'] != 'Final Inspection Approved':
            raise ValueError("NOC issuance can only be initiated after Stage 2 Final Inspection Report is Approved by Headquarters (status 'Final Inspection Approved').")
        _assert_noc_prerequisites(conn, app_id)
        _sync_application_status(conn, app_id, 'Pending Final Headquarters Approval', remarks=r_clean or app_row['remarks'], extra_sets={'noc_initiated_by': user['id'], 'noc_initiated_at': utc_now_sql(), 'noc_initiation_remarks': r_clean})
        _notify_app_templated(conn, app_row, 'noc_submitted_for_final_approval', 'noc', f'Submitted for Final Headquarters Approval ({app_id})', f"Application {app_id} ({app_row['establishment_name']}) is now Pending Final Headquarters Approval.", remarks=r_clean)
        notify_all_admins(conn, app_row['customer_id'], 'NOC Issuance Request Pending Headquarters Approval', f"Application {app_id} ({app_row['establishment_name']}) submitted by {user['name']} for Final Headquarters Approval.", 'noc')
        log_audit(conn, user['id'], 'admin', 'NOC_ISSUANCE_INITIATED', 'application', app_id, app_row['customer_id'], r_clean or 'Submitted for Final Headquarters Approval')


def hq_decide_noc_issuance(auth_user: dict[str, Any], app_id: str, decision: str, remarks: str = '', validity_months: int | None = None, return_stage: str = 'Second Inspection Pending', expiry_seconds: int | None = None) -> dict[str, Any]:
    user = require_role(auth_user, 'admin')
    if decision not in ('approve', 'reject', 'request_info'):
        raise ValueError('Invalid Headquarters approval decision.')
    r_clean = str(remarks or '').strip()
    with db_transaction() as conn:
        app_row = _fetch_app_ctx(conn, app_id)
        if app_row['status'] not in ('Pending Final Headquarters Approval', 'Final Inspection Approved', 'Final Inspection Report Submitted'):
            raise ValueError('Final NOC approval requires both inspections to be completed.')
        now_sql = utc_now_sql()
        if decision == 'approve':
            completed_insp = _assert_noc_prerequisites(conn, app_id)['secondInspection']
            conn.execute("UPDATE applications SET status='NOC Approved', hq_reviewed_by=?, hq_reviewed_at=?, hq_review_remarks=?, updated_at=? WHERE id=?", (user['id'], now_sql, r_clean, now_sql, app_id))
            log_audit(conn, user['id'], 'admin', 'NOC_HQ_APPROVED', 'application', app_id, app_row['customer_id'], r_clean or 'Final approval granted')
            months, fu_m = int(validity_months) if validity_months else int(get_rule(conn, 'noc_validity_months', 12)), int(get_rule(conn, 'follow_up_interval_months', 6))
            issue_d = iso_date_offset(0); noc_no = generate_noc_number(conn)
            if expiry_seconds and int(expiry_seconds) > 0:
                sec = min(59, max(1, int(expiry_seconds)))
                exp_dt = datetime.now(timezone.utc) + timedelta(seconds=sec)
                exp_d, expires_at = exp_dt.strftime('%Y-%m-%d'), exp_dt.strftime('%Y-%m-%d %H:%M:%S')
            else:
                exp_d, expires_at = add_months(issue_d, months), ''
            prev = conn.execute("SELECT id FROM noc_records WHERE customer_id=? AND status IN ('Active','Expiring Soon','Expired') ORDER BY id DESC LIMIT 1", (app_row['customer_id'],)).fetchone()
            conn.execute("UPDATE noc_records SET status='Superseded' WHERE customer_id=? AND status IN ('Active','Expiring Soon')", (app_row['customer_id'],))
            noc_id = int(conn.execute("INSERT INTO noc_records (noc_number, customer_id, application_id, establishment_id, issue_date, validity_months, expiry_date, expires_at, status, issued_by, previous_noc_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Active', ?, ?)", (noc_no, app_row['customer_id'], app_id, app_row['establishment_id'], issue_d, months, exp_d, expires_at, user['id'], prev['id'] if prev else None)).lastrowid)
            _sync_application_status(conn, app_id, 'NOC Issued', remarks=r_clean or f'NOC {noc_no} issued.')
            if app_row['type'] == 'renewal':
                conn.execute('UPDATE renewal_applications SET new_noc_id=? WHERE application_id=?', (noc_id, app_id))
            next_fu = add_months(issue_d, fu_m)
            conn.execute("INSERT INTO follow_ups (customer_id, officer_id, previous_follow_up_date, due_date, status) VALUES (?, ?, ?, ?, 'Scheduled')", (app_row['customer_id'], completed_insp['officer_id'], issue_d, next_fu))
            _notify_app_templated(conn, app_row, 'final_noc_approved', 'noc', f'Fire NOC Issued: {noc_no}', f'Your Fire NOC {noc_no} has been issued ({expires_at or exp_d}). View it in the NOC section.', remarks=r_clean, extra_ctx={'noc_number': noc_no, 'issue_date': issue_d, 'expiry_date': expires_at or exp_d, 'next_follow_up_date': next_fu})
            log_audit(conn, user['id'], 'admin', 'NOC_ISSUED', 'noc', noc_no, app_row['customer_id'], f'Issued {noc_no} expires {expires_at or exp_d}')
            return {'status': 'NOC Issued', 'nocId': noc_id, 'nocNumber': noc_no, 'issueDate': issue_d, 'expiryDate': expires_at or exp_d}
        if not r_clean:
            raise ValueError('Remarks are required when rejecting NOC issuance.' if decision == 'reject' else 'Remarks specifying the required additional information are required.')
        if decision == 'reject':
            _sync_application_status(conn, app_id, 'NOC Issuance Rejected', remarks=r_clean, extra_sets={'hq_reviewed_by': user['id'], 'hq_reviewed_at': now_sql, 'hq_review_remarks': r_clean})
            _notify_app_templated(conn, app_row, 'noc_issuance_rejected', 'noc', f'NOC Issuance Rejected ({app_id})', f'Headquarters rejected NOC issuance for {app_id}. Remarks: {r_clean}', remarks=r_clean)
            log_audit(conn, user['id'], 'admin', 'NOC_HQ_REJECTED', 'application', app_id, app_row['customer_id'], r_clean)
            return {'status': 'NOC Issuance Rejected'}
        if return_stage not in ('Document Corrections Required', 'Physical Verification Pending', 'Equipment Installation Pending', 'Second Inspection Pending', 'Final Inspection Approved'):
            raise ValueError('Invalid return stage for additional information request.')
        _sync_application_status(conn, app_id, return_stage, remarks=r_clean, extra_sets={'hq_reviewed_by': user['id'], 'hq_reviewed_at': now_sql, 'hq_review_remarks': r_clean})
        create_notification(conn, app_row['customer_user_id'], app_row['customer_id'], f'Additional Information Requested ({app_id})', f'Headquarters requested additional information ({return_stage}): {r_clean}', 'application', 'email')
        notify_all_admins(conn, app_row['customer_id'], f'HQ Requested Additional Info ({app_id})', f'Returned to {return_stage}: {r_clean}', 'noc')
        log_audit(conn, user['id'], 'admin', 'NOC_HQ_INFO_REQUESTED', 'application', app_id, app_row['customer_id'], f'Returned to {return_stage}: {r_clean}')
        return {'status': return_stage}


# ==================== TWO-STAGE PHYSICAL VERIFICATION WORKFLOW ====================

def _validate_stage_inspection(conn: sqlite3.Connection, user: dict[str, Any], inspection_id: int, confirm_password: str, expected_stage: int) -> tuple[sqlite3.Row, sqlite3.Row]:
    if confirm_password:
        ur = conn.execute('SELECT password_hash FROM users WHERE id=?', (user['id'],)).fetchone()
        if not ur or not verify_password(confirm_password, ur['password_hash']):
            raise PermissionError('Password verification failed.')
    insp = conn.execute('SELECT * FROM inspections WHERE id=?', (inspection_id,)).fetchone()
    if not insp:
        raise LookupError('Inspection record not found.')
    if int(insp['inspection_stage']) != expected_stage:
        raise ValueError(f"This inspection belongs to Stage {2 if expected_stage == 1 else 1}; submit the {'Final' if expected_stage == 1 else 'First'} Inspection Report instead.")
    if user['role'] == 'officer' and insp['officer_id'] != user.get('officerId'):
        raise PermissionError('You are not assigned to this inspection.')
    if not insp['application_id']:
        raise ValueError(f'Stage {expected_stage} inspection must be linked to an application.')
    return insp, _fetch_app_ctx(conn, insp['application_id'])


def _insert_evidence_batch(conn: sqlite3.Connection, app_id: str, cid: str, insp_id: int | None, stage: str, user: dict[str, Any], items: list[dict[str, Any]], *, allow_video: bool = False, default_mime: str = 'image/jpeg', default_caption: str = '') -> list[dict[str, Any]]:
    saved = []
    for item in items:
        st = save_uploaded_file(item['fileName'], item.get('mimeType') or '', item['rawBytes'], allow_video=allow_video, allow_documents=not allow_video)
        mime = item.get('mimeType') or (st.get('mimeType') if allow_video else None) or default_mime
        cap = str(item.get('caption') or default_caption).strip()
        conn.execute('INSERT INTO inspection_evidence (application_id, customer_id, inspection_id, evidence_stage, uploaded_by, uploader_role, file_name, mime_type, file_size, storage_path, caption) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                     (app_id, cid, insp_id, stage, user['id'], user['role'], st['safeFileName'], mime, st['fileSize'], st['storageName'], cap))
        saved.append({**st, 'mimeType': mime, 'caption': cap})
    return saved


def _upsert_summary_report(conn: sqlite3.Connection, insp: sqlite3.Row, insp_date: str, findings: str, equip_cond: str, obs: str, recs: str, remarks: str) -> int:
    comp = conn.execute('SELECT id FROM inspection_reports WHERE inspection_id=?', (insp['id'],)).fetchone()
    if comp:
        conn.execute('UPDATE inspection_reports SET inspection_date=?, findings=?, equipment_condition=?, compliance_observations=?, recommended_actions=?, final_remarks=? WHERE id=?', (insp_date, findings, equip_cond, obs, recs, remarks, comp['id']))
        return int(comp['id'])
    return int(conn.execute("INSERT INTO inspection_reports (inspection_id, customer_id, officer_id, inspection_date, findings, equipment_condition, compliance_observations, violations_identified, recommended_actions, final_remarks) VALUES (?, ?, ?, ?, ?, ?, ?, 'None', ?, ?)",
                            (insp['id'], insp['customer_id'], insp['officer_id'], insp_date, findings, equip_cond, obs, recs, remarks)).lastrowid)


def _complete_inspection_visit(conn: sqlite3.Connection, insp: sqlite3.Row, insp_status: str, app_id: str) -> None:
    conn.execute('UPDATE inspections SET status=? WHERE id=?', (insp_status, insp['id']))
    if insp['appointment_id']:
        conn.execute("UPDATE appointments SET status='Completed' WHERE id=?", (insp['appointment_id'],))
    conn.execute("UPDATE officer_assignments SET status='Completed' WHERE application_id=? AND officer_id=?", (app_id, insp['officer_id']))


def submit_first_inspection_report(auth_user: dict[str, Any], inspection_id: int, *, confirm_password: str = '', building_length_ft: float, building_width_ft: float, building_height_ft: float, total_area_sqft: float, floor_count: int, floor_details: str, usage_details: str = 'General', occupancy_details: str = 'Standard', safety_assessment: str = 'Floor plan added', inspection_observations: str = 'Initial physical inspection completed', customer_instructions: str = '', officer_remarks: str = 'Completed', recommendations: list[dict[str, Any]], photos: list[dict[str, Any]] | None = None, inspection_date: str | None = None) -> int:
    user = require_role(auth_user, 'officer')
    if building_length_ft <= 0 or building_width_ft <= 0 or building_height_ft <= 0 or total_area_sqft <= 0 or floor_count <= 0:
        raise ValueError('Building length, width, height, total area, and floor count must all be positive numbers.')
    if not str(floor_details or '').strip():
        raise ValueError('Floor plan details are required.')
    clean_recs = []
    for rec in recommendations or ():
        name, loc, qty = str(rec.get('equipmentName') or rec.get('equipment_name') or '').strip(), str(rec.get('installationLocation') or rec.get('installation_location') or '').strip() or 'Building Premises', int(rec.get('requiredQuantity') or rec.get('required_quantity') or 0)
        if name:
            if qty <= 0:
                raise ValueError('Every prescribed equipment entry requires a name and positive quantity.')
            clean_recs.append({'name': name, 'category': str(rec.get('category') or 'Fire Extinguisher').strip(), 'qty': qty, 'loc': loc, 'spec': str(rec.get('specifications') or '').strip()})
    if not clean_recs:
        raise ValueError('Specify at least one prescribed safety equipment item (e.g. Fire Extinguisher).')
    with db_transaction() as conn:
        insp, app_row = _validate_stage_inspection(conn, user, inspection_id, confirm_password, 1); app_id = app_row['id']
        ex_rep = conn.execute('SELECT * FROM first_inspection_reports WHERE inspection_id=?', (inspection_id,)).fetchone()
        if ex_rep and ex_rep['hq_status'] not in ('Rejected', 'Additional Info Required'):
            raise ValueError('First Inspection Report already submitted.')
        _insert_evidence_batch(conn, app_id, insp['customer_id'], inspection_id, 'first_inspection_photo', user, photos or [])
        insp_d = inspection_date or iso_date_offset(0)
        vals = (float(building_length_ft), float(building_width_ft), float(building_height_ft), float(total_area_sqft), int(floor_count), floor_details.strip(), str(usage_details or 'General').strip(), str(occupancy_details or 'Standard').strip(), str(safety_assessment or 'Floor plan added').strip(), str(inspection_observations or 'Initial physical inspection completed').strip(), str(customer_instructions or '').strip(), str(officer_remarks or 'Completed').strip())
        if ex_rep:
            rep_id = int(ex_rep['id'])
            conn.execute("UPDATE first_inspection_reports SET inspection_date=?, building_length_ft=?, building_width_ft=?, building_height_ft=?, total_area_sqft=?, floor_count=?, floor_details=?, usage_details=?, occupancy_details=?, safety_assessment=?, inspection_observations=?, customer_instructions=?, officer_remarks=?, hq_status='Approved', hq_reviewed_by=?, hq_reviewed_at=?, hq_remarks='', submitted_at=? WHERE id=?", (insp_d, *vals, user['id'], utc_now_sql(), utc_now_sql(), rep_id))
            conn.execute('DELETE FROM equipment_recommendations WHERE first_report_id=?', (rep_id,))
        else:
            rep_id = int(conn.execute("INSERT INTO first_inspection_reports (inspection_id, application_id, customer_id, officer_id, inspection_date, building_length_ft, building_width_ft, building_height_ft, total_area_sqft, floor_count, floor_details, usage_details, occupancy_details, safety_assessment, inspection_observations, customer_instructions, officer_remarks, hq_status, hq_reviewed_by, hq_reviewed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'Approved',?,?)", (inspection_id, app_id, insp['customer_id'], insp['officer_id'], insp_d, *vals, user['id'], utc_now_sql())).lastrowid)
        for rec in clean_recs:
            conn.execute("INSERT INTO equipment_recommendations (first_report_id, application_id, customer_id, equipment_name, category, required_quantity, installed_quantity, installation_location, specifications, customer_status) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, 'Pending')", (rep_id, app_id, insp['customer_id'], rec['name'], rec['category'], rec['qty'], rec['loc'], rec['spec']))
        _upsert_summary_report(conn, insp, insp_d, f"Dimensions: {building_length_ft}ft L x {building_width_ft}ft W x {building_height_ft}ft H | Area: {total_area_sqft} sq.ft | Floors: {floor_count} ({floor_details.strip()})", vals[8], vals[9], '; '.join(f"{r['name']} x{r['qty']} ({r['loc']})" for r in clean_recs), vals[11])
        _complete_inspection_visit(conn, insp, 'Successful', app_id)
        _sync_application_status(conn, app_id, 'Second Inspection Pending', remarks='First inspection is done, proceed with second.')
        notify_all_admins(conn, insp['customer_id'], f'First Physical Inspection Done ({app_id})', f"Officer {insp['officer_id']} completed First Physical Inspection (floor plan & {len(clean_recs)} equipment item(s)) for {app_row['customer_name']}.", 'inspection')
        create_notification(conn, app_row['customer_user_id'], insp['customer_id'], f'First Inspection Done ({app_id})', 'First inspection is done, proceed with second.', 'inspection', 'in_app')
        log_audit(conn, user['id'], user['role'], 'FIRST_INSPECTION_SUBMITTED', 'first_inspection_report', str(rep_id), insp['customer_id'], f'Completed Stage 1 for {app_id} ({len(clean_recs)} equipment)')
    return rep_id


def hq_review_first_inspection_report(auth_user: dict[str, Any], report_id: int, decision: str, remarks: str = '') -> str:
    user = require_role(auth_user, 'admin')
    if decision not in ('approve', 'reject', 'request_info'):
        raise ValueError('Invalid Headquarters review decision.')
    r_clean = str(remarks or '').strip()
    if decision in ('reject', 'request_info') and not r_clean:
        raise ValueError('Remarks are required when rejecting or requesting additional information.')
    with db_transaction() as conn:
        rep = conn.execute('SELECT * FROM first_inspection_reports WHERE id=?', (report_id,)).fetchone()
        if not rep:
            raise LookupError('First Inspection Report not found.')
        app_row, off_row, now_sql = _fetch_app_ctx(conn, rep['application_id']), conn.execute('SELECT user_id FROM officers WHERE id=?', (rep['officer_id'],)).fetchone(), utc_now_sql()
        if decision == 'approve':
            if conn.execute('SELECT COUNT(*) as c FROM equipment_recommendations WHERE first_report_id=?', (report_id,)).fetchone()['c'] == 0:
                raise ValueError('At least one equipment recommendation must exist before approving the First Inspection Report.')
            conn.execute("UPDATE first_inspection_reports SET hq_status='Approved', hq_reviewed_by=?, hq_reviewed_at=?, hq_remarks=? WHERE id=?", (user['id'], now_sql, r_clean or 'Approved by Headquarters.', report_id))
            _sync_application_status(conn, rep['application_id'], 'Second Inspection Pending', remarks=r_clean or rep['customer_instructions'] or 'First Inspection Report approved. You may now book Stage 2 Physical Inspection; the Investigating Officer will add and verify installed equipment.')
            _notify_app_templated(conn, app_row, 'first_inspection_approved', 'inspection', f"First Inspection Approved — Stage 2 Booking Unlocked ({rep['application_id']})", f"Headquarters approved Stage 1 for {rep['application_id']}. You may now book your Stage 2 Physical Inspection; the Investigating Officer will add and verify installed equipment.", remarks=r_clean or rep['customer_instructions'] or 'Book Stage 2 Physical Inspection in Inspections.')
            log_audit(conn, user['id'], 'admin', 'FIRST_REPORT_HQ_APPROVED', 'first_inspection_report', str(report_id), rep['customer_id'], r_clean or 'Approved Stage 1 report (Stage 2 unlocked)')
            return 'Second Inspection Pending'
        hq_stat = 'Rejected' if decision == 'reject' else 'Additional Info Required'
        conn.execute('UPDATE first_inspection_reports SET hq_status=?, hq_reviewed_by=?, hq_reviewed_at=?, hq_remarks=? WHERE id=?', (hq_stat, user['id'], now_sql, r_clean, report_id))
        _sync_application_status(conn, rep['application_id'], 'First Inspection Corrections Required', remarks=r_clean)
        if off_row:
            create_notification(conn, off_row['user_id'], rep['customer_id'], f"Stage 1 Report {hq_stat} ({rep['application_id']})", f'Headquarters {hq_stat.lower()} the First Inspection Report #{report_id}: {r_clean}', 'inspection', 'in_app')
        _notify_app_templated(conn, app_row, 'first_inspection_rejected', 'inspection', f"First Inspection Report Returned ({rep['application_id']})", f'Headquarters requested officer clarifications on Stage 1 report: {r_clean}', remarks=r_clean)
        log_audit(conn, user['id'], 'admin', f'FIRST_REPORT_{hq_stat.upper()}', 'first_inspection_report', str(report_id), rep['customer_id'], r_clean)
        return 'First Inspection Corrections Required'


def _sync_rec_to_equipment_inventory(conn: sqlite3.Connection, *, customer_id: str, establishment_id: int, actor_user_id: int, rec_id: int, name: str, category: str, quantity: int, location: str, notes: str = '') -> str | None:
    """Ensure a verified equipment recommendation has a verified record in the equipment inventory."""
    if quantity <= 0:
        return None
    marker = f'[REC-{rec_id}]'
    existing = conn.execute('SELECT id FROM equipment WHERE customer_id=? AND document_note LIKE ? LIMIT 1', (customer_id, f'%{marker}%')).fetchone()
    note_txt = f'{marker} Location: {location}. {notes}'.strip()
    today = iso_date_offset(0)
    if existing:
        conn.execute("UPDATE equipment SET quantity=?, condition='Verified Good', status='Active', last_inspection_date=?, document_note=? WHERE id=?", (int(quantity), today, note_txt, existing['id']))
        return existing['id']
    return _insert_verified_equipment(conn, customer_id=customer_id, establishment_id=establishment_id, actor_user_id=actor_user_id, name=name, category=category, quantity=int(quantity), installation_date=today, expiry_date=add_months(today, 24), document_note=note_txt, verified=True)


def officer_add_application_equipment(auth_user: dict[str, Any], application_id: str, *, equipment_name: str, category: str, quantity: int, installation_location: str, specifications: str = '', installation_date: str | None = None, expiry_date: str | None = None, verification_notes: str = '') -> int:
    user = require_role(auth_user, 'officer')
    name, loc, qty = str(equipment_name or '').strip(), str(installation_location or '').strip(), int(quantity or 0)
    if not name or not loc or qty <= 0:
        raise ValueError('Equipment name, installation location, and positive quantity are required.')
    with db_transaction() as conn:
        app_row = _fetch_app_ctx(conn, application_id)
        if not can_access_customer_record(conn, user, app_row['customer_id']):
            raise PermissionError('Only the assigned Investigating Officer can add equipment for this application.')
        rep = conn.execute("SELECT id, hq_status FROM first_inspection_reports WHERE application_id=? AND hq_status='Approved' ORDER BY id DESC LIMIT 1", (application_id,)).fetchone()
        if not rep:
            raise PermissionError('Equipment additions unlock after Headquarters approves the First Inspection Report.')
        now_sql = utc_now_sql()
        notes_c = str(verification_notes or '').strip() or 'Added and verified on-site by Investigating Officer.'
        rec_id = int(conn.execute(
            "INSERT INTO equipment_recommendations (first_report_id, application_id, customer_id, equipment_name, category, required_quantity, installed_quantity, installation_location, specifications, customer_status, officer_verified_installed, officer_condition, officer_accessible, officer_location_verified, officer_verification_notes, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Verified', 1, 'Working', 1, 1, ?, ?)",
            (rep['id'], application_id, app_row['customer_id'], name, str(category or 'Fire Extinguisher').strip(), qty, qty, loc, str(specifications or '').strip(), notes_c, now_sql),
        ).lastrowid)
        today = installation_date or iso_date_offset(0)
        exp_d = expiry_date or add_months(today, 24)
        _insert_verified_equipment(conn, customer_id=app_row['customer_id'], establishment_id=app_row['establishment_id'], actor_user_id=user['id'], name=name, category=str(category or 'Fire Extinguisher').strip(), quantity=qty, installation_date=today, expiry_date=exp_d, document_note=f'[REC-{rec_id}] Location: {loc}. {notes_c}', verified=True)
        create_notification(conn, app_row['customer_user_id'], app_row['customer_id'], f'Equipment Added & Verified ({application_id})', f'Investigating Officer added and verified {name} (Qty {qty}) at {loc}.', 'equipment', 'in_app')
        notify_all_admins(conn, app_row['customer_id'], f'Officer Added Verified Equipment ({application_id})', f"Officer {user['name']} added & verified {name} (x{qty}) for {application_id}.", 'equipment')
        log_audit(conn, user['id'], 'officer', 'OFFICER_EQUIPMENT_ADDED', 'equipment_recommendation', str(rec_id), app_row['customer_id'], f'{name} x{qty} ({loc})')
    return rec_id


def officer_verify_recommendation_item(auth_user: dict[str, Any], recommendation_id: int, *, installed_quantity: int, verified_installed: bool, accessible: bool, location_verified: bool, condition: str = 'Working', notes: str = '') -> str:
    user = require_role(auth_user, 'officer')
    if int(installed_quantity) < 0:
        raise ValueError('Installed quantity cannot be negative.')
    with db_transaction() as conn:
        rec = conn.execute('SELECT * FROM equipment_recommendations WHERE id=?', (recommendation_id,)).fetchone()
        if not rec:
            raise LookupError('Equipment recommendation record not found.')
        app_row = _fetch_app_ctx(conn, rec['application_id'])
        if not can_access_customer_record(conn, user, app_row['customer_id']):
            raise PermissionError('Only the assigned Investigating Officer can verify equipment installation.')
        rep = conn.execute('SELECT hq_status FROM first_inspection_reports WHERE id=?', (rec['first_report_id'],)).fetchone()
        if not rep or rep['hq_status'] != 'Approved':
            raise PermissionError('First Inspection Report must be approved before verifying equipment installation.')
        qty = int(installed_quantity)
        passed = bool(verified_installed and accessible and location_verified and qty >= int(rec['required_quantity']))
        st_val = 'Verified' if passed else 'Deficient'
        cond_val = str(condition or ('Working' if passed else 'Missing')).strip()
        notes_c = str(notes or '').strip()
        conn.execute(
            'UPDATE equipment_recommendations SET installed_quantity=?, customer_status=?, officer_verified_installed=?, officer_condition=?, officer_accessible=?, officer_location_verified=?, officer_verification_notes=?, updated_at=? WHERE id=?',
            (qty, st_val, 1 if verified_installed else 0, cond_val, 1 if accessible else 0, 1 if location_verified else 0, notes_c, utc_now_sql(), recommendation_id),
        )
        if passed:
            _sync_rec_to_equipment_inventory(conn, customer_id=app_row['customer_id'], establishment_id=app_row['establishment_id'], actor_user_id=user['id'], rec_id=recommendation_id, name=rec['equipment_name'], category=rec['category'], quantity=qty, location=rec['installation_location'], notes=notes_c)
        log_audit(conn, user['id'], 'officer', 'OFFICER_EQUIPMENT_VERIFIED', 'equipment_recommendation', str(recommendation_id), app_row['customer_id'], f"{rec['equipment_name']}: qty={qty}, status={st_val}")
    return st_val


def update_equipment_recommendation_progress(auth_user: dict[str, Any], recommendation_id: int, installed_quantity: int, customer_status: str, customer_notes: str = '') -> None:
    raise PermissionError('Only the Investigating Officer can add and verify installed equipment.')


def upload_equipment_compliance_evidence(auth_user: dict[str, Any], application_id: str, evidence_stage: str, file_name: str, mime_type: str, raw_bytes: bytes, *, recommendation_id: int | None = None, caption: str = '') -> int:
    user = require_role(auth_user, 'officer')
    if evidence_stage not in ('customer_equipment_photo', 'customer_equipment_certificate'):
        raise ValueError('Invalid equipment evidence stage.')
    with db_transaction() as conn:
        app_row = conn.execute('SELECT id, customer_id FROM applications WHERE id=?', (application_id,)).fetchone()
        if not app_row:
            raise LookupError('Application not found.')
        if not can_access_customer_record(conn, user, app_row['customer_id']):
            raise PermissionError('Only the assigned Investigating Officer can upload equipment verification evidence.')
        rep = conn.execute('SELECT hq_status FROM first_inspection_reports WHERE application_id=? ORDER BY id DESC LIMIT 1', (application_id,)).fetchone()
        if not rep or rep['hq_status'] != 'Approved':
            raise PermissionError('Equipment verification uploads unlock after Headquarters approves the First Inspection Report.')
        st = save_uploaded_file(file_name, mime_type or '', raw_bytes, allow_video=False, allow_documents=True)
        ev_id = int(conn.execute("INSERT INTO inspection_evidence (application_id, customer_id, recommendation_id, evidence_stage, uploaded_by, uploader_role, file_name, mime_type, file_size, storage_path, caption) VALUES (?, ?, ?, ?, ?, 'officer', ?, ?, ?, ?, ?)", (application_id, app_row['customer_id'], recommendation_id, evidence_stage, user['id'], st['safeFileName'], mime_type or st.get('mimeType') or 'application/octet-stream', st['fileSize'], st['storageName'], str(caption or '').strip())).lastrowid)
        log_audit(conn, user['id'], 'officer', 'EQUIPMENT_EVIDENCE_UPLOADED', 'inspection_evidence', str(ev_id), app_row['customer_id'], f'{evidence_stage}: {st["safeFileName"]}')
    return ev_id


def submit_fire_safety_training(auth_user: dict[str, Any], application_id: str, *, trainee_name: str, trainee_role: str, training_provider: str, training_percentage: float, completion_date: str, file_name: str | None = None, mime_type: str | None = None, raw_bytes: bytes | None = None) -> int:
    user = require_role(auth_user, 'officer'); t_name = str(trainee_name or '').strip()
    if not t_name or not completion_date:
        raise ValueError('Trainee name and completion date are required.')
    pct = float(training_percentage)
    if pct < 0 or pct > 100:
        raise ValueError('Training percentage must be between 0 and 100.')
    with db_transaction() as conn:
        app_row = _fetch_app_ctx(conn, application_id)
        if not can_access_customer_record(conn, user, app_row['customer_id']):
            raise PermissionError('Only the assigned Investigating Officer can record and verify trainee assessments.')
        rep = conn.execute('SELECT hq_status FROM first_inspection_reports WHERE application_id=? ORDER BY id DESC LIMIT 1', (application_id,)).fetchone()
        if not rep or rep['hq_status'] != 'Approved':
            raise PermissionError('Fire Safety Training records open after Headquarters approves the First Inspection Report.')
        rules_cfg, now_sql = _get_two_stage_rules(conn), utc_now_sql()
        st = save_uploaded_file(file_name, mime_type or '', raw_bytes, allow_video=False, allow_documents=True) if (file_name and raw_bytes) else None
        status_val = 'Verified' if pct >= rules_cfg['minPercentage'] else 'Rejected'
        remarks_val = f"Verified on-site by Investigating Officer ({pct:.0f}% vs min {rules_cfg['minPercentage']:.0f}%)." if status_val == 'Verified' else f"Score {pct:.0f}% below minimum {rules_cfg['minPercentage']:.0f}%."
        tr_id = int(conn.execute("INSERT INTO fire_safety_training_records (application_id, customer_id, trainee_name, trainee_role, training_provider, training_percentage, completion_date, completion_status, evidence_file_name, evidence_mime_type, evidence_file_size, evidence_storage_path, verified_by, verified_at, verifier_remarks, officer_trial_verified) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (application_id, app_row['customer_id'], t_name, str(trainee_role or 'Designated Safety Representative').strip(), str(training_provider or '').strip(), pct, completion_date, status_val, st['safeFileName'] if st else '', (mime_type or st.get('mimeType') or '') if st else '', st['fileSize'] if st else 0, st['storageName'] if st else '', user['id'], now_sql, remarks_val, 1 if status_val == 'Verified' else 0)).lastrowid)
        notify_all_admins(conn, app_row['customer_id'], f'Officer Recorded Training ({application_id})', f"Investigating Officer {user['name']} recorded & marked {status_val} training for {t_name} ({pct:.0f}%).", 'training')
        log_audit(conn, user['id'], 'officer', 'OFFICER_TRAINING_RECORDED', 'fire_safety_training', str(tr_id), app_row['customer_id'], f'{t_name} ({pct:.0f}%) -> {status_val}')
    return tr_id


def verify_fire_safety_training(auth_user: dict[str, Any], training_id: int, decision: str, remarks: str = '') -> str:
    user = require_role(auth_user, 'officer')
    if decision not in ('verify', 'reject'):
        raise ValueError("Decision must be 'verify' or 'reject'.")
    r_clean = str(remarks or '').strip()
    if decision == 'reject' and not r_clean:
        raise ValueError('Remarks explaining why training was rejected are required.')
    with db_transaction() as conn:
        tr = conn.execute('SELECT * FROM fire_safety_training_records WHERE id=?', (training_id,)).fetchone()
        if not tr:
            raise LookupError('Training record not found.')
        if not can_access_customer_record(conn, user, tr['customer_id']):
            raise PermissionError('Only the assigned investigating officer can verify this trainee certificate.')
        app_row, rules_cfg, now_sql = _fetch_app_ctx(conn, tr['application_id']), _get_two_stage_rules(conn), utc_now_sql()
        if decision == 'verify':
            if float(tr['training_percentage']) < rules_cfg['minPercentage']:
                raise ValueError(f"Training score {tr['training_percentage']:.1f}% is below the required criteria ({rules_cfg['minPercentage']:.1f}%).")
            if rules_cfg['certificateRequired'] and not tr['evidence_storage_path']:
                raise ValueError('Supporting training certificate evidence is required before verification.')
            conn.execute("UPDATE fire_safety_training_records SET completion_status='Verified', verified_by=?, verified_at=?, verifier_remarks=?, updated_at=? WHERE id=?", (user['id'], now_sql, r_clean or f"Verified by Investigating Officer against certificate and {rules_cfg['minPercentage']:.0f}% criteria.", now_sql, training_id))
            if not _try_unlock_second_inspection(conn, tr['application_id'], user['id'], actor_role='officer'):
                _notify_app_templated(conn, app_row, 'training_verified', 'training', f"Fire Safety Training Verified ({tr['application_id']})", f"Training for {tr['trainee_name']} verified by Investigating Officer. Complete/await Equipment Readiness HQ verification to unlock Stage 2.", remarks='Trainee certificate verified by Investigating Officer.')
            notify_all_admins(conn, tr['customer_id'], f"Trainee Certificate Verified ({tr['application_id']})", f"Investigating Officer {user['name']} verified training for {tr['trainee_name']} ({tr['training_percentage']:.0f}%).", 'training')
            log_audit(conn, user['id'], 'officer', 'TRAINING_VERIFIED', 'fire_safety_training', str(training_id), tr['customer_id'], f"{tr['trainee_name']} verified by officer ({tr['training_percentage']}%)")
            return 'Verified'
        conn.execute("UPDATE fire_safety_training_records SET completion_status='Rejected', verified_by=?, verified_at=?, verifier_remarks=?, updated_at=? WHERE id=?", (user['id'], now_sql, r_clean, now_sql, training_id))
        if app_row['status'] == 'Second Inspection Pending' and not _get_two_stage_verification_state(conn, tr['application_id'])['trainingSatisfied']:
            _sync_application_status(conn, tr['application_id'], 'Readiness & Training Verification Pending', remarks=r_clean)
        _notify_app_templated(conn, app_row, 'training_rejected', 'training', f"Fire Safety Training Rejected ({tr['application_id']})", f"Trainee certificate verification for {tr['trainee_name']} was rejected by Investigating Officer: {r_clean}", remarks=r_clean)
        log_audit(conn, user['id'], 'officer', 'TRAINING_REJECTED', 'fire_safety_training', str(training_id), tr['customer_id'], r_clean)
        return 'Rejected'


def submit_equipment_readiness_declaration(auth_user: dict[str, Any], application_id: str, notes: str = '') -> str:
    raise PermissionError('Equipment installation and readiness are verified by the Investigating Officer only.')


def hq_verify_equipment_readiness(auth_user: dict[str, Any], application_id: str, approved: bool, remarks: str = '') -> str:
    user = require_role(auth_user, 'officer'); r_clean = str(remarks or '').strip()
    if not approved and not r_clean:
        raise ValueError('Remarks are required when marking equipment installation deficient.')
    with db_transaction() as conn:
        app_row, state, now_sql = _fetch_app_ctx(conn, application_id), _get_two_stage_verification_state(conn, application_id), utc_now_sql()
        if not can_access_customer_record(conn, user, app_row['customer_id']):
            raise PermissionError('Only the assigned Investigating Officer can verify equipment installation.')
        if approved:
            if not state['allRecommendationsOfficerVerified']:
                raise ValueError('Verify every prescribed equipment item on-site before marking installation verified.')
            conn.execute('UPDATE applications SET equipment_readiness_confirmed=1, equipment_readiness_at=COALESCE(equipment_readiness_at, ?), equipment_readiness_verified=1, equipment_readiness_verified_by=?, equipment_readiness_verified_at=?, equipment_readiness_verifier_remarks=?, updated_at=? WHERE id=?', (now_sql, user['id'], now_sql, r_clean or 'Equipment installation verified by Investigating Officer.', now_sql, application_id))
            notify_all_admins(conn, app_row['customer_id'], f'Equipment Installation Verified ({application_id})', f"Investigating Officer {user['name']} verified all installed equipment for {application_id}.", 'equipment')
            log_audit(conn, user['id'], 'officer', 'EQUIPMENT_READINESS_VERIFIED', 'application', application_id, app_row['customer_id'], r_clean or 'Verified by Investigating Officer')
            return app_row['status']
        conn.execute('UPDATE applications SET equipment_readiness_confirmed=0, equipment_readiness_verified=0, equipment_readiness_verified_by=?, equipment_readiness_verified_at=?, equipment_readiness_verifier_remarks=?, updated_at=? WHERE id=?', (user['id'], now_sql, r_clean, now_sql, application_id))
        create_notification(conn, app_row['customer_user_id'], app_row['customer_id'], f'Equipment Installation Corrections Required ({application_id})', f'Investigating Officer noted equipment deficiencies: {r_clean}', 'equipment', 'email')
        log_audit(conn, user['id'], 'officer', 'EQUIPMENT_READINESS_RETURNED', 'application', application_id, app_row['customer_id'], r_clean)
        return app_row['status']


def submit_final_inspection_report(auth_user: dict[str, Any], inspection_id: int, *, confirm_password: str, trial_date: str, trial_time: str, customer_participant_name: str, customer_understood_procedures: bool, item_verifications: list[dict[str, Any]], equipment_verification_summary: str, practical_trial_results: str, training_verification_summary: str, officer_observations: str, final_recommendations: str, outcome: str, videos: list[dict[str, Any]] | None = None, photos: list[dict[str, Any]] | None = None, new_equipments: list[dict[str, Any]] | None = None, training_percentage: float | None = None) -> str:
    user = require_role(auth_user, 'officer')
    if outcome not in ('Successful', 'Unsuccessful'):
        raise ValueError("Trial outcome must be 'Successful' or 'Unsuccessful'.")
    if not str(customer_participant_name or '').strip():
        raise ValueError('Name of the participating customer or designated trained representative is required.')
    for lbl, txt in (('Equipment verification summary', equipment_verification_summary), ('Practical trial results', practical_trial_results), ('Training verification summary', training_verification_summary), ('Officer observations', officer_observations), ('Final recommendations', final_recommendations)):
        if not str(txt or '').strip():
            raise ValueError(f'{lbl} is required.')
    with db_transaction() as conn:
        insp, app_row = _validate_stage_inspection(conn, user, inspection_id, confirm_password, 2); app_id = app_row['id']
        state = _get_two_stage_verification_state(conn, app_id)
        if not state['secondInspectionUnlocked']:
            raise ValueError('Stage 2 requires First Inspection Report approval by Headquarters.')
        ex_rep = conn.execute('SELECT * FROM final_inspection_reports WHERE inspection_id=?', (inspection_id,)).fetchone()
        if ex_rep and ex_rep['hq_status'] not in ('Rejected', 'Additional Evidence Required'):
            raise ValueError(f"Final Inspection Report already submitted (HQ status: {ex_rep['hq_status']}).")
        ex_vids = conn.execute("SELECT COUNT(*) as c FROM inspection_evidence WHERE application_id=? AND evidence_stage='second_inspection_video'", (app_id,)).fetchone()['c']
        if state['rules']['secondVideoRequired'] and not (videos or []) and ex_vids == 0:
            raise ValueError('Mandatory video evidence of the Practical Fire Safety Trial must be uploaded before submitting the Final Inspection Report.')
        now_sql = utc_now_sql()
        for ne in new_equipments or ():
            ne_name = str(ne.get('equipmentName') or '').strip()
            ne_loc = str(ne.get('installationLocation') or '').strip()
            ne_qty = int(ne.get('quantity') or 0)
            if ne_name or ne_loc:
                if not ne_name or not ne_loc or ne_qty <= 0:
                    raise ValueError('Each added equipment item requires name, positive quantity, and installation location.')
                new_rec_id = int(conn.execute(
                    "INSERT INTO equipment_recommendations (first_report_id, application_id, customer_id, equipment_name, category, required_quantity, installed_quantity, installation_location, specifications, customer_status, officer_verified_installed, officer_condition, officer_accessible, officer_location_verified, officer_verification_notes, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Verified', 1, 'Working', 1, 1, 'Added & verified by Investigating Officer in Stage 2.', ?)",
                    (state['firstReport']['id'], app_id, insp['customer_id'], ne_name, str(ne.get('category') or 'Fire Extinguisher').strip(), ne_qty, ne_qty, ne_loc, str(ne.get('specifications') or '').strip(), now_sql),
                ).lastrowid)
                _sync_rec_to_equipment_inventory(conn, customer_id=insp['customer_id'], establishment_id=app_row['establishment_id'], actor_user_id=user['id'], rec_id=new_rec_id, name=ne_name, category=str(ne.get('category') or 'Fire Extinguisher').strip(), quantity=ne_qty, location=ne_loc, notes='Added & verified in Stage 2')
        rec_rows = conn.execute('SELECT * FROM equipment_recommendations WHERE application_id=? ORDER BY id ASC', (app_id,)).fetchall()
        ver_map = {int(iv['id']): iv for iv in (item_verifications or [])}
        if outcome == 'Successful':
            if not customer_understood_procedures:
                raise ValueError('Cannot mark Practical Fire Safety Trial Successful unless designated customer/representative demonstrated understanding of fire safety procedures.')
            for r in rec_rows:
                iv = ver_map.get(int(r['id']))
                if iv is None and int(r['officer_verified_installed']) == 1:
                    continue
                iv = iv or {}
                if not iv.get('verifiedInstalled') or not iv.get('accessible') or not iv.get('locationVerified'):
                    raise ValueError(f"All equipment items must pass installed, accessibility, and location checks to mark Trial Successful (check '{r['equipment_name']}').")
        saved_vids = _insert_evidence_batch(conn, app_id, insp['customer_id'], inspection_id, 'second_inspection_video', user, videos or [], allow_video=True, default_mime='video/mp4', default_caption='Practical Fire Safety Trial Video')
        _insert_evidence_batch(conn, app_id, insp['customer_id'], inspection_id, 'second_inspection_photo', user, photos or [], default_caption='Stage 2 Verification Photo')
        for r in rec_rows:
            iv = ver_map.get(int(r['id']))
            if iv is None and int(r['officer_verified_installed']) == 1:
                continue
            iv = iv or {}
            is_i, is_a, is_l = (1 if iv.get(k) else 0 for k in ('verifiedInstalled', 'accessible', 'locationVerified'))
            inst_q = int(iv.get('installedQuantity')) if iv.get('installedQuantity') is not None else (int(r['required_quantity']) if is_i else int(r['installed_quantity'] or 0))
            cond_v = str(iv.get('condition') or ('Working' if is_i else 'Missing')).strip()
            note_v = str(iv.get('notes') or '').strip()
            ok_item = bool(is_i and is_a and is_l and inst_q >= int(r['required_quantity']))
            conn.execute('UPDATE equipment_recommendations SET installed_quantity=?, officer_verified_installed=?, officer_condition=?, officer_accessible=?, officer_location_verified=?, officer_verification_notes=?, customer_status=?, updated_at=? WHERE id=?', (inst_q, is_i, cond_v, is_a, is_l, note_v, 'Verified' if ok_item else 'Deficient', now_sql, r['id']))
            if ok_item:
                _sync_rec_to_equipment_inventory(conn, customer_id=insp['customer_id'], establishment_id=app_row['establishment_id'], actor_user_id=user['id'], rec_id=int(r['id']), name=r['equipment_name'], category=r['category'], quantity=inst_q, location=r['installation_location'], notes=note_v)
        if outcome == 'Successful':
            conn.execute("UPDATE applications SET equipment_readiness_confirmed=1, equipment_readiness_at=COALESCE(equipment_readiness_at, ?), equipment_readiness_verified=1, equipment_readiness_verified_by=?, equipment_readiness_verified_at=COALESCE(equipment_readiness_verified_at, ?), equipment_readiness_verifier_remarks=CASE WHEN equipment_readiness_verifier_remarks='' THEN 'Verified on-site by Investigating Officer during Stage 2 inspection.' ELSE equipment_readiness_verifier_remarks END, updated_at=? WHERE id=?", (now_sql, user['id'], now_sql, now_sql, app_id))
            if not state['trainingSatisfied'] and state['rules']['trainingRequired']:
                pct_val = float(training_percentage) if training_percentage is not None else state['rules']['minPercentage']
                if pct_val < state['rules']['minPercentage']:
                    raise ValueError(f"Training score {pct_val:.0f}% is below required minimum ({state['rules']['minPercentage']:.0f}%).")
                conn.execute("INSERT INTO fire_safety_training_records (application_id, customer_id, trainee_name, trainee_role, training_provider, training_percentage, completion_date, completion_status, verified_by, verified_at, verifier_remarks, officer_trial_verified, officer_trial_notes) VALUES (?, ?, ?, 'Designated Safety Representative', 'On-Site Practical Assessment', ?, ?, 'Verified', ?, ?, 'Verified on-site by Investigating Officer during Stage 2 practical trial.', 1, ?)", (app_id, insp['customer_id'], customer_participant_name.strip(), pct_val, trial_date, user['id'], now_sql, training_verification_summary.strip()))
        conn.execute('UPDATE fire_safety_training_records SET officer_trial_verified=?, officer_trial_notes=?, updated_at=? WHERE application_id=?', (1 if customer_understood_procedures else 0, training_verification_summary.strip(), now_sql, app_id))
        vals = (trial_date, trial_time, customer_participant_name.strip(), 1 if customer_understood_procedures else 0, equipment_verification_summary.strip(), practical_trial_results.strip(), training_verification_summary.strip(), officer_observations.strip(), final_recommendations.strip(), outcome)
        if ex_rep:
            rep_id = int(ex_rep['id'])
            conn.execute("UPDATE final_inspection_reports SET trial_date=?, trial_time=?, customer_participant_name=?, customer_understood_procedures=?, equipment_verification_summary=?, practical_trial_results=?, training_verification_summary=?, officer_observations=?, final_recommendations=?, outcome=?, hq_status='Pending HQ Review', hq_reviewed_by=NULL, hq_reviewed_at=NULL, hq_remarks='', submitted_at=? WHERE id=?", (*vals, now_sql, rep_id))
        else:
            rep_id = int(conn.execute("INSERT INTO final_inspection_reports (inspection_id, application_id, customer_id, officer_id, trial_date, trial_time, customer_participant_name, customer_understood_procedures, equipment_verification_summary, practical_trial_results, training_verification_summary, officer_observations, final_recommendations, outcome, hq_status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,'Pending HQ Review')", (inspection_id, app_id, insp['customer_id'], insp['officer_id'], *vals)).lastrowid)
        comp_id = _upsert_summary_report(conn, insp, trial_date, practical_trial_results.strip(), equipment_verification_summary.strip(), officer_observations.strip(), final_recommendations.strip(), f'Stage 2 Practical Trial ({outcome})')
        conn.execute('DELETE FROM inspection_findings WHERE report_id=?', (comp_id,))
        for r in rec_rows:
            iv = ver_map.get(int(r['id']), {})
            ok = bool(iv.get('verifiedInstalled') and iv.get('accessible') and iv.get('locationVerified'))
            conn.execute('INSERT INTO inspection_findings (report_id, checklist_item, status, notes) VALUES (?, ?, ?, ?)', (comp_id, f"{r['equipment_name']} ({r['installation_location']})", 'Pass' if ok else 'Fail', str(iv.get('notes') or iv.get('condition') or '')))
        _complete_inspection_visit(conn, insp, outcome, app_id)
        _sync_application_status(conn, app_id, 'Final Inspection Report Submitted', remarks=f'Stage 2 Practical Fire Safety Trial ({outcome}) & Final Inspection Report forwarded to Headquarters with video evidence.')
        notify_all_admins(conn, insp['customer_id'], f'Final Inspection Report & Video Submitted ({app_id})', f"Officer {insp['officer_id']} submitted Stage 2 Final Inspection Report ({outcome}) with {len(saved_vids)} video(s) for {app_row['establishment_name']}.", 'inspection')
        create_notification(conn, app_row['customer_user_id'], insp['customer_id'], f'Second Physical Inspection & Practical Trial Recorded ({app_id})', f'Your Stage 2 Practical Fire Safety Trial ({outcome}) has been forwarded to Headquarters for final inspection approval.', 'inspection', 'in_app')
        log_audit(conn, user['id'], user['role'], 'FINAL_INSPECTION_SUBMITTED', 'final_inspection_report', str(rep_id), insp['customer_id'], f'Stage 2 trial outcome={outcome}, participant={customer_participant_name}')
    return outcome


def hq_review_final_inspection_report(auth_user: dict[str, Any], final_report_id: int, decision: str, remarks: str = '') -> str:
    user = require_role(auth_user, 'admin')
    if decision not in ('approve', 'reject', 'request_reinspection'):
        raise ValueError('Invalid Headquarters Final Inspection decision.')
    r_clean = str(remarks or '').strip()
    if decision in ('reject', 'request_reinspection') and not r_clean:
        raise ValueError('Detailed remarks are required when rejecting or requesting another inspection / additional evidence.')
    with db_transaction() as conn:
        rep = conn.execute('SELECT * FROM final_inspection_reports WHERE id=?', (final_report_id,)).fetchone()
        if not rep:
            raise LookupError('Final Inspection Report not found.')
        app_row, off_row, state, now_sql = _fetch_app_ctx(conn, rep['application_id']), conn.execute('SELECT user_id FROM officers WHERE id=?', (rep['officer_id'],)).fetchone(), _get_two_stage_verification_state(conn, rep['application_id']), utc_now_sql()
        if decision == 'approve':
            if rep['outcome'] != 'Successful':
                raise ValueError('Cannot approve a Final Inspection Report whose Practical Trial outcome is Unsuccessful.')
            if state['rules']['secondVideoRequired'] and not state['secondVideos']:
                raise ValueError('Cannot approve Final Inspection Report without uploaded Practical Trial video evidence.')
            if not state['allRecommendationsOfficerVerified']:
                raise ValueError('All recommended equipment items must pass Stage 2 officer verification before Headquarters approval.')
            if not state['trainingSatisfied']:
                raise ValueError('Fire Safety Training verification requirements must be satisfied before Final Inspection approval.')
            conn.execute("UPDATE final_inspection_reports SET hq_status='Approved', hq_reviewed_by=?, hq_reviewed_at=?, hq_remarks=? WHERE id=?", (user['id'], now_sql, r_clean or 'Approved by Headquarters.', final_report_id))
            _sync_application_status(conn, rep['application_id'], 'Final Inspection Approved', remarks=r_clean or 'Final Inspection Report & video proof approved by Headquarters. Eligible for NOC initiation.')
            _notify_app_templated(conn, app_row, 'final_inspection_approved', 'inspection', f"Final Physical Inspection Approved ({rep['application_id']})", f"Headquarters approved the Final Inspection Report for {rep['application_id']}.", remarks=r_clean or 'Proceeding to NOC Issuance review.')
            log_audit(conn, user['id'], 'admin', 'FINAL_INSPECTION_HQ_APPROVED', 'final_inspection_report', str(final_report_id), rep['customer_id'], r_clean or 'Final inspection approved')
            return 'Final Inspection Approved'
        is_rej = decision == 'reject'
        hq_stat, next_st = ('Rejected', 'Final Inspection Rejected') if is_rej else ('Additional Evidence Required', 'Second Inspection Pending')
        conn.execute('UPDATE final_inspection_reports SET hq_status=?, hq_reviewed_by=?, hq_reviewed_at=?, hq_remarks=? WHERE id=?', (hq_stat, user['id'], now_sql, r_clean, final_report_id))
        _sync_application_status(conn, rep['application_id'], next_st, remarks=r_clean)
        if off_row:
            create_notification(conn, off_row['user_id'], rep['customer_id'], f"Final Inspection Report Rejected ({rep['application_id']})" if is_rej else f"Additional Evidence / Re-Inspection Required ({rep['application_id']})", r_clean, 'inspection', 'in_app')
        _notify_app_templated(conn, app_row, 'final_inspection_rejected', 'inspection', f"Final Inspection Rejected ({rep['application_id']})" if is_rej else f"Re-Inspection / Additional Evidence Required ({rep['application_id']})", f"Headquarters {'rejected the Final Inspection Report' if is_rej else 'requested another Stage 2 inspection / additional evidence'} for {rep['application_id']}: {r_clean}", remarks=r_clean)
        log_audit(conn, user['id'], 'admin', 'FINAL_INSPECTION_HQ_REJECTED' if is_rej else 'FINAL_INSPECTION_REINSPECTION_REQUESTED', 'final_inspection_report', str(final_report_id), rep['customer_id'], r_clean)
        return next_st


def verify_equipment(auth_user: dict[str, Any], equipment_id: str, verified: bool = True, notes: str = '') -> None:
    user = require_role(auth_user, 'officer')
    with db_transaction() as conn:
        eq = conn.execute('SELECT * FROM equipment WHERE id=?', (equipment_id,)).fetchone()
        if not eq:
            raise LookupError('Equipment record not found.')
        if not can_access_customer_record(conn, user, eq['customer_id']):
            raise PermissionError('Access denied.')
        cust = conn.execute('SELECT user_id FROM customers WHERE id=?', (eq['customer_id'],)).fetchone()
        nxt = 'Active' if verified else 'Replacement Required'
        conn.execute('UPDATE equipment SET status=?, condition=?, last_inspection_date=? WHERE id=?', (nxt, 'Verified Good' if verified else 'Verification Failed', iso_date_offset(0), equipment_id))
        conn.execute('INSERT INTO equipment_history (equipment_id, customer_id, action, previous_status, new_status, notes, acted_by) VALUES (?, ?, ?, ?, ?, ?, ?)', (equipment_id, eq['customer_id'], 'Officer Verified Replacement' if verified else 'Replacement Verification Failed', eq['status'], nxt, notes or '', user['id']))
        if verified:
            old_eq = conn.execute('SELECT * FROM equipment WHERE replaced_by_id=?', (equipment_id,)).fetchone()
            if old_eq:
                conn.execute("UPDATE equipment SET status='Replaced' WHERE id=?", (old_eq['id'],))
                conn.execute("INSERT INTO equipment_history (equipment_id, customer_id, action, previous_status, new_status, notes, acted_by) VALUES (?, ?, 'Superseded by Verified Replacement', ?, 'Replaced', ?, ?)", (old_eq['id'], eq['customer_id'], old_eq['status'], f'Replaced by verified unit {equipment_id}', user['id']))
        create_notification(conn, cust['user_id'], eq['customer_id'], f"Equipment {equipment_id} Verification {'Approved' if verified else 'Rejected'}", f"Officer verified {eq['name']} ({equipment_id}) as {nxt}. {notes or ''}", 'equipment', 'in_app')
        log_audit(conn, user['id'], user['role'], 'EQUIPMENT_VERIFIED', 'equipment', equipment_id, eq['customer_id'], f'Verified={verified}. {notes or ""}')


def list_portal_follow_ups(auth_user: dict[str, Any]) -> list[dict[str, Any]]:
    user = require_role(auth_user, 'admin', 'officer'); is_off = user['role'] == 'officer'
    conn = get_connection()
    try:
        sql = f"SELECT f.*, c.full_name as customer_name, o.name as officer_name, fr.id as report_id, fr.observations, fr.admin_reviewed, fr.admin_remarks, fr.submitted_at FROM follow_ups f JOIN customers c ON c.id=f.customer_id LEFT JOIN officers o ON o.id=f.officer_id LEFT JOIN follow_up_reports fr ON fr.follow_up_id=f.id {'WHERE f.officer_id=?' if is_off else ''} ORDER BY f.due_date ASC"
        return rows_to_dicts(conn.execute(sql, (user['officerId'],) if is_off else ()).fetchall())
    finally:
        conn.close()


def submit_follow_up_report(auth_user: dict[str, Any], follow_up_id: int, *, equipment_used: bool, equipment_functional: bool, equipment_expired: bool, replacement_required: bool, new_equipment_installed: bool, violations_exist: bool, observations: str) -> str:
    user = require_role(auth_user, 'officer', 'admin')
    if not observations:
        raise ValueError('Follow-up observations are required.')
    with db_transaction() as conn:
        fu = conn.execute('SELECT * FROM follow_ups WHERE id=?', (follow_up_id,)).fetchone()
        if not fu:
            raise LookupError('Follow-up record not found.')
        if user['role'] == 'officer' and fu['officer_id'] and fu['officer_id'] != user.get('officerId'):
            raise PermissionError('Only the assigned officer may submit this follow-up.')
        off_id = fu['officer_id'] or user.get('officerId')
        if not off_id:
            raise ValueError('An officer must be assigned before submitting a follow-up report.')
        today, next_due = iso_date_offset(0), add_months(iso_date_offset(0), int(get_rule(conn, 'follow_up_interval_months', 6)))
        cust = conn.execute('SELECT user_id FROM customers WHERE id=?', (fu['customer_id'],)).fetchone()
        conn.execute('INSERT INTO follow_up_reports (follow_up_id, customer_id, officer_id, equipment_used, equipment_functional, equipment_expired, replacement_required, new_equipment_installed, violations_exist, observations) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                     (follow_up_id, fu['customer_id'], off_id, int(bool(equipment_used)), int(bool(equipment_functional)), int(bool(equipment_expired)), int(bool(replacement_required)), int(bool(new_equipment_installed)), int(bool(violations_exist)), observations))
        conn.execute("UPDATE follow_ups SET status='Completed', escalated=0 WHERE id=?", (follow_up_id,))
        conn.execute("INSERT INTO follow_ups (customer_id, officer_id, previous_follow_up_date, due_date, status) VALUES (?, ?, ?, ?, 'Scheduled')", (fu['customer_id'], off_id, today, next_due))
        create_notification(conn, cust['user_id'], fu['customer_id'], 'Six-Month Follow-Up Completed', f'Mandatory follow-up completed on {today}. Next follow-up is scheduled for {next_due}.', 'follow_up', 'in_app')
        notify_all_admins(conn, fu['customer_id'], 'Follow-Up Report Submitted', f"Follow-up #{follow_up_id} for {fu['customer_id']} completed by {off_id}. Next follow-up scheduled for {next_due}.", 'follow_up')
        log_audit(conn, user['id'], user['role'], 'FOLLOW_UP_SUBMITTED', 'follow_up', str(follow_up_id), fu['customer_id'], f'Completed; next due {next_due}')
    return next_due


def review_follow_up_report(auth_user: dict[str, Any], follow_up_id: int, admin_remarks: str = 'Reviewed and accepted by Department Head') -> None:
    user = require_role(auth_user, 'admin')
    with db_transaction() as conn:
        if conn.execute('UPDATE follow_up_reports SET admin_reviewed=1, admin_remarks=? WHERE follow_up_id=?', (admin_remarks, follow_up_id)).rowcount == 0:
            raise LookupError('Follow-up report not found.')
        log_audit(conn, user['id'], 'admin', 'FOLLOW_UP_REVIEWED', 'follow_up', str(follow_up_id), None, admin_remarks)


def create_violation(auth_user: dict[str, Any], *, customer_id: str, category: str, description: str, required_action: str, evidence_notes: str = '', deadline_days: int | None = None, officer_id: str | None = None) -> int:
    user = require_role(auth_user, 'officer', 'admin')
    if not customer_id or not category or not description or not required_action:
        raise ValueError('Customer ID, category, description, and required action are required.')
    with db_transaction() as conn:
        if not can_access_customer_record(conn, user, customer_id):
            raise PermissionError('Access denied for this customer.')
        eff_off = user.get('officerId') or officer_id
        if not eff_off:
            raise ValueError('An officer must be selected or signed in to record a violation.')
        cust = conn.execute('SELECT user_id FROM customers WHERE id=?', (customer_id,)).fetchone()
        if not cust:
            raise LookupError('Customer not found.')
        dl = iso_date_offset(int(deadline_days) if deadline_days else int(get_rule(conn, 'violation_correction_days', 15)))
        vid = int(conn.execute("INSERT INTO violations (customer_id, officer_id, category, description, evidence_notes, required_action, deadline, status) VALUES (?, ?, ?, ?, ?, ?, ?, 'Notice Issued')", (customer_id, eff_off, category, description, evidence_notes or '', required_action, dl)).lastrowid)
        create_notification(conn, cust['user_id'], customer_id, f'Fire Safety Violation Notice: {category}', f'{description} Required corrective action: {required_action} (Deadline: {dl}).', 'violation', 'email')
        log_audit(conn, user['id'], user['role'], 'VIOLATION_CREATED', 'violation', str(vid), customer_id, description)
    return vid


def verify_violation(auth_user: dict[str, Any], violation_id: int, outcome: str) -> None:
    user = require_role(auth_user, 'officer', 'admin')
    if outcome not in ('Resolved', 'Escalated'):
        raise ValueError('Outcome must be Resolved or Escalated.')
    with db_transaction() as conn:
        viol = conn.execute('SELECT * FROM violations WHERE id=?', (violation_id,)).fetchone()
        if not viol:
            raise LookupError('Violation not found.')
        if not can_access_customer_record(conn, user, viol['customer_id']):
            raise PermissionError('Access denied.')
        cust = conn.execute('SELECT user_id FROM customers WHERE id=?', (viol['customer_id'],)).fetchone()
        conn.execute('UPDATE violations SET status=? WHERE id=?', (outcome, violation_id))
        conn.execute('UPDATE corrective_actions SET verified_by=?, verification_outcome=?, verified_at=? WHERE violation_id=? AND verified_at IS NULL', (user.get('officerId') or viol['officer_id'], outcome, utc_now_sql(), violation_id))
        create_notification(conn, cust['user_id'], viol['customer_id'], f'Violation #{violation_id} {outcome}', f'Your corrective action submission for violation #{violation_id} was verified as {outcome}.', 'violation', 'in_app')
        log_audit(conn, user['id'], user['role'], 'VIOLATION_VERIFIED', 'violation', str(violation_id), viol['customer_id'], f'Outcome: {outcome}')


def complete_stage2_inspection(auth_user: dict[str, Any], inspection_id: int) -> str:
    user = require_role(auth_user, 'officer')
    with db_transaction() as conn:
        insp, app_row = _validate_stage_inspection(conn, user, inspection_id, '', 2)
        app_id, now_sql, today = app_row['id'], utc_now_sql(), iso_date_offset(0)
        for r in conn.execute('SELECT * FROM equipment_recommendations WHERE application_id=? ORDER BY id ASC', (app_id,)).fetchall():
            qty = int(r['required_quantity'])
            conn.execute("UPDATE equipment_recommendations SET installed_quantity=?, customer_status='Verified', officer_verified_installed=1, officer_condition='Working', officer_accessible=1, officer_location_verified=1, updated_at=? WHERE id=?", (qty, now_sql, r['id']))
            _sync_rec_to_equipment_inventory(conn, customer_id=insp['customer_id'], establishment_id=app_row['establishment_id'], actor_user_id=user['id'], rec_id=int(r['id']), name=r['equipment_name'], category=r['category'], quantity=qty, location=r['installation_location'])
        ex_rep = conn.execute('SELECT id FROM final_inspection_reports WHERE inspection_id=?', (inspection_id,)).fetchone()
        vals = (today, '11:00 AM', app_row['customer_name'], 1, 'Verified on-site', 'Second inspection done and verified', 'Verified', 'Verified by officer', 'Approve NOC', 'Successful')
        if ex_rep:
            conn.execute("UPDATE final_inspection_reports SET trial_date=?, trial_time=?, customer_participant_name=?, customer_understood_procedures=?, equipment_verification_summary=?, practical_trial_results=?, training_verification_summary=?, officer_observations=?, final_recommendations=?, outcome=?, hq_status='Approved', hq_reviewed_by=?, hq_reviewed_at=?, submitted_at=? WHERE id=?", (*vals, user['id'], now_sql, now_sql, ex_rep['id']))
        else:
            conn.execute("INSERT INTO final_inspection_reports (inspection_id, application_id, customer_id, officer_id, trial_date, trial_time, customer_participant_name, customer_understood_procedures, equipment_verification_summary, practical_trial_results, training_verification_summary, officer_observations, final_recommendations, outcome, hq_status, hq_reviewed_by, hq_reviewed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,'Approved',?,?)", (inspection_id, app_id, insp['customer_id'], insp['officer_id'], *vals, user['id'], now_sql))
        _complete_inspection_visit(conn, insp, 'Successful', app_id)
        _sync_application_status(conn, app_id, 'Pending Final Headquarters Approval', remarks='Both physical inspections are done and verified.')
        notify_all_admins(conn, insp['customer_id'], f'Both Inspections Done ({app_id})', f"Both inspections are done and verified by Officer {insp['officer_id']} for {app_row['customer_name']} ({app_id}). Ready in Final Submissions.", 'inspection')
        create_notification(conn, app_row['customer_user_id'], insp['customer_id'], f'Second Inspection Done ({app_id})', 'Second physical inspection is done and verified. Your application is submitted for final NOC issuance.', 'inspection', 'in_app')
        log_audit(conn, user['id'], 'officer', 'SECOND_INSPECTION_VERIFIED', 'inspection', str(inspection_id), insp['customer_id'], f'Stage 2 verified for {app_id}')
    return app_id


def list_renewals(auth_user: dict[str, Any]) -> list[dict[str, Any]]:
    require_role(auth_user, 'admin')
    conn = get_connection()
    try:
        return rows_to_dicts(conn.execute(
            "SELECT r.*, c.full_name as customer_name, c.phone as customer_phone, a.status as application_status, a.submitted_at as renewal_application_date, "
            "prev.noc_number as current_noc_number, prev.expiry_date as current_expiry_date, prev.expires_at as current_expires_at, prev.status as current_noc_status, "
            "nxt.noc_number as new_noc_number, "
            "(SELECT d.id FROM application_documents d WHERE d.application_id=r.application_id ORDER BY d.id DESC LIMIT 1) as video_doc_id, "
            "(SELECT d.file_name FROM application_documents d WHERE d.application_id=r.application_id ORDER BY d.id DESC LIMIT 1) as video_file_name "
            "FROM renewal_applications r JOIN customers c ON c.id=r.customer_id JOIN applications a ON a.id=r.application_id "
            "JOIN noc_records prev ON prev.id=r.previous_noc_id LEFT JOIN noc_records nxt ON nxt.id=r.new_noc_id ORDER BY r.id DESC"
        ).fetchall())
    finally:
        conn.close()


def submit_customer_renewal(auth_user: dict[str, Any], file_name: str, mime_type: str, raw_bytes: bytes) -> dict[str, str]:
    user = require_role(auth_user, 'customer'); cid = user['customerId']
    saved = save_uploaded_file(file_name, mime_type or 'video/mp4', raw_bytes, allow_video=True, allow_documents=False)
    with db_transaction() as conn:
        prev = conn.execute('SELECT * FROM noc_records WHERE customer_id=? ORDER BY id DESC LIMIT 1', (cid,)).fetchone()
        if not prev:
            raise ValueError('No existing NOC found for renewal.')
        cust = conn.execute('SELECT * FROM customers WHERE id=?', (cid,)).fetchone()
        app_id, now_sql = generate_application_id(conn), utc_now_sql()
        conn.execute("INSERT INTO applications (id, customer_id, establishment_id, type, status, applicant_name, contact_phone, contact_email, submitted_at, updated_at) VALUES (?, ?, ?, 'renewal', 'Application Submitted', ?, ?, ?, ?, ?)", (app_id, cid, prev['establishment_id'], cust['full_name'], cust['phone'], cust['email'], now_sql, now_sql))
        conn.execute("INSERT INTO renewal_applications (application_id, customer_id, previous_noc_id, status) VALUES (?, ?, ?, 'Submitted')", (app_id, cid, prev['id']))
        conn.execute("INSERT INTO application_documents (application_id, customer_id, category, file_name, mime_type, file_size, storage_path, status) VALUES (?, ?, 'Fire Activity Inspection Video', ?, ?, ?, ?, 'Uploaded')", (app_id, cid, saved['safeFileName'], saved['mimeType'], saved['fileSize'], saved['storageName']))
        create_notification(conn, user['id'], cid, f'Renewal Submitted ({app_id})', f'Renewal application {app_id} submitted with recent fire activity inspection video.', 'renewal', 'in_app')
        notify_all_admins(conn, cid, f'NOC Renewal Submitted ({app_id})', f"Customer {cust['full_name']} ({cid}) submitted renewal application {app_id} for NOC {prev['noc_number']}.", 'renewal')
        log_audit(conn, user['id'], 'customer', 'RENEWAL_SUBMITTED', 'application', app_id, cid, f"Uploaded {saved['safeFileName']}")
    return {'applicationId': app_id, 'fileName': saved['safeFileName']}


def approve_renewal_noc(auth_user: dict[str, Any], app_id: str, expiry_seconds: int = 30) -> dict[str, Any]:
    user = require_role(auth_user, 'admin')
    with db_transaction() as conn:
        app_row = _fetch_app_ctx(conn, app_id)
        if app_row['type'] != 'renewal':
            raise ValueError('Application is not a renewal request.')
        conn.execute("UPDATE application_documents SET status='Verified' WHERE application_id=?", (app_id,))
        now_sql, issue_d, noc_no = utc_now_sql(), iso_date_offset(0), generate_noc_number(conn)
        sec = min(59, max(1, int(expiry_seconds or 30)))
        exp_dt = datetime.now(timezone.utc) + timedelta(seconds=sec)
        exp_d, expires_at = exp_dt.strftime('%Y-%m-%d'), exp_dt.strftime('%Y-%m-%d %H:%M:%S')
        prev = conn.execute('SELECT id FROM noc_records WHERE customer_id=? ORDER BY id DESC LIMIT 1', (app_row['customer_id'],)).fetchone()
        conn.execute("UPDATE noc_records SET status='Superseded' WHERE customer_id=? AND status IN ('Active','Expiring Soon','Expired')", (app_row['customer_id'],))
        noc_id = int(conn.execute("INSERT INTO noc_records (noc_number, customer_id, application_id, establishment_id, issue_date, validity_months, expiry_date, expires_at, status, issued_by, previous_noc_id) VALUES (?, ?, ?, ?, ?, 12, ?, ?, 'Active', ?, ?)", (noc_no, app_row['customer_id'], app_id, app_row['establishment_id'], issue_d, exp_d, expires_at, user['id'], prev['id'] if prev else None)).lastrowid)
        conn.execute("UPDATE applications SET status='NOC Issued', hq_reviewed_by=?, hq_reviewed_at=?, updated_at=? WHERE id=?", (user['id'], now_sql, now_sql, app_id))
        conn.execute("UPDATE renewal_applications SET new_noc_id=?, status='Approved' WHERE application_id=?", (noc_id, app_id))
        create_notification(conn, app_row['customer_user_id'], app_row['customer_id'], f'NOC Renewed: {noc_no}', f'Your Fire NOC renewal ({app_id}) is approved. New NOC {noc_no} issued.', 'renewal', 'in_app')
        log_audit(conn, user['id'], 'admin', 'NOC_RENEWED', 'noc', noc_no, app_row['customer_id'], f'Renewed {noc_no} expires {expires_at}')
    return {'nocNumber': noc_no, 'expiryDate': expires_at}


def list_expired_nocs(auth_user: dict[str, Any]) -> list[dict[str, Any]]:
    require_role(auth_user, 'admin', 'officer')
    with db_transaction() as wconn:
        sync_expired_nocs(wconn)
    conn = get_connection()
    try:
        return rows_to_dicts(conn.execute(
            "SELECT n.*, c.full_name as customer_name, c.phone as customer_phone, e.name as establishment_name "
            "FROM noc_records n JOIN customers c ON c.id=n.customer_id JOIN establishments e ON e.id=n.establishment_id "
            "WHERE n.status='Expired' ORDER BY n.id DESC"
        ).fetchall())
    finally:
        conn.close()


def list_enforcement_data(auth_user: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    user = require_role(auth_user, 'admin', 'officer'); is_off, off_id = user['role'] == 'officer', user.get('officerId')
    conn = get_connection()
    try:
        cases = rows_to_dicts(conn.execute(f"SELECT ec.*, c.full_name as customer_name, c.phone as customer_phone, o.name as officer_name, n.noc_number, n.expiry_date as noc_expiry_date FROM enforcement_cases ec JOIN customers c ON c.id=ec.customer_id LEFT JOIN officers o ON o.id=ec.officer_id LEFT JOIN noc_records n ON n.id=ec.noc_id {'WHERE ec.officer_id=?' if is_off else ''} ORDER BY ec.created_at DESC", (off_id,) if is_off else ()).fetchall())
        penalties = rows_to_dicts(conn.execute(f"SELECT p.*, c.full_name as customer_name FROM penalties p JOIN customers c ON c.id=p.customer_id {'WHERE p.enforcement_case_id IN (SELECT id FROM enforcement_cases WHERE officer_id=?)' if is_off else ''} ORDER BY p.id DESC", (off_id,) if is_off else ()).fetchall())
        return {'cases': cases, 'penalties': penalties}
    finally:
        conn.close()


def record_penalty_payment(auth_user: dict[str, Any], penalty_id: int, method: str = 'Department Treasury Counter', reference_number: str | None = None) -> None:
    user = require_role(auth_user, 'admin'); ref = reference_number or f'TR-{int(time.time() * 1000)}'
    with db_transaction() as conn:
        p = conn.execute('SELECT * FROM penalties WHERE id=?', (penalty_id,)).fetchone()
        if not p:
            raise LookupError('Penalty not found.')
        conn.execute("INSERT INTO payments (penalty_id, customer_id, amount, method, reference_number, status, recorded_by) VALUES (?, ?, ?, ?, ?, 'Completed', ?)", (penalty_id, p['customer_id'], p['amount'], method, ref, user['id']))
        conn.execute("UPDATE penalties SET status='Paid' WHERE id=?", (penalty_id,))
        log_audit(conn, user['id'], 'admin', 'PENALTY_PAYMENT_RECORDED', 'penalty', str(penalty_id), p['customer_id'], f'Recorded payment {ref}')


def execute_compliance_sweep(auth_user: dict[str, Any]) -> dict[str, int]:
    user = require_role(auth_user, 'admin')
    summary = run_compliance_sweep(user['id'])
    with db_transaction() as conn:
        log_audit(conn, user['id'], 'admin', 'COMPLIANCE_SWEEP_EXECUTED', 'system', 'compliance_engine', None, json.dumps(summary))
    return summary
