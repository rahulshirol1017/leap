import io, os, secrets, sqlite3, textwrap, threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from fastapi import APIRouter, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, StreamingResponse
from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from PIL import Image, ImageDraw, ImageFont
from backend.auth import log_audit, require_role
from backend.compliance_engine import run_compliance_sweep
import backend.db as _db_mod
from backend.db import db_transaction, generate_application_id, generate_customer_id, generate_enforcement_case_id, get_connection, get_rule, hash_password, iso_date_offset, rows_to_dicts, utc_now_sql
from frontend.web.deps import get_session_user, render_flash_oob, templates, unauthorized_response

router = APIRouter()
_EXCEL_LOCK = threading.Lock()
POSTAL_STATUSES = ['Generated', 'Dispatched', 'In Transit', 'Delivered', 'Returned / Undelivered']
POSTAL_SERVICES = ['India Post Speed Post', 'India Post Registered Post AD', 'Courier Dispatch', 'Department Hand Delivery']
VALID_IMPORT_APP_STATUSES = {'Draft', 'Application Submitted', 'Under Document Verification', 'Documents Verified', 'NOC Issued'}
REGISTER_SPECS = [
    {'key': 'applications', 'file': 'applications_register.xlsx', 'sheet': 'Applications', 'title': 'Applications Register', 'desc': 'All Fire NOC & renewal applications synced with current workflow statuses.'},
    {'key': 'nocs', 'file': 'noc_register.xlsx', 'sheet': 'Issued_NOCs', 'title': 'NOC Certificate Register', 'desc': 'Issued, expiring soon, expired, and superseded Fire NOCs with expiry dates.'},
    {'key': 'enforcement', 'file': 'enforcement_register.xlsx', 'sheet': 'Enforcement_Penalties', 'title': 'Enforcement & Penalty Register', 'desc': 'Non-compliance cases, overdue renewals, assessed penalties, and deadlines.'},
    {'key': 'postal_dispatch', 'file': 'postal_dispatch_register.xlsx', 'sheet': 'Postal_Dispatch', 'title': 'Postal Dispatch Register', 'desc': 'Official expiry notices, complete postal addresses, tracking numbers, and delivery status.'},
]
_XLSX_MIME = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'


def get_registers_dir() -> Path:
    reg_dir = Path(os.environ.get('FIRE_NOC_DB_PATH') or _db_mod.DB_PATH).resolve().parent / 'registers'
    reg_dir.mkdir(parents=True, exist_ok=True)
    return reg_dir


def ensure_tools_schema() -> None:
    conn = get_connection()
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS postal_notices (id INTEGER PRIMARY KEY AUTOINCREMENT, notice_number TEXT NOT NULL UNIQUE, noc_id INTEGER NOT NULL UNIQUE REFERENCES noc_records(id) ON DELETE CASCADE, customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE, application_id TEXT NOT NULL, enforcement_case_id TEXT NOT NULL DEFAULT '', penalty_id INTEGER, noc_number TEXT NOT NULL, applicant_name TEXT NOT NULL, establishment_name TEXT NOT NULL, postal_address TEXT NOT NULL, contact_phone TEXT NOT NULL DEFAULT '', contact_email TEXT NOT NULL DEFAULT '', issue_date TEXT NOT NULL, expiry_date TEXT NOT NULL, days_overdue INTEGER NOT NULL DEFAULT 0, penalty_amount REAL NOT NULL DEFAULT 0, compliance_deadline TEXT NOT NULL, dispatch_status TEXT NOT NULL DEFAULT 'Generated' CHECK(dispatch_status IN ('Generated','Dispatched','In Transit','Delivered','Returned / Undelivered')), dispatch_date TEXT NOT NULL DEFAULT '', postal_service TEXT NOT NULL DEFAULT '', tracking_number TEXT NOT NULL DEFAULT '', delivery_date TEXT NOT NULL DEFAULT '', delivery_remarks TEXT NOT NULL DEFAULT '', generated_by INTEGER REFERENCES users(id), generated_at TEXT NOT NULL DEFAULT (datetime('now')), updated_at TEXT NOT NULL DEFAULT (datetime('now')))"
        )
        conn.commit()
    finally:
        conn.close()


def _generate_notice_number(conn: sqlite3.Connection) -> str:
    max_num = 0
    for r in conn.execute('SELECT notice_number FROM postal_notices').fetchall():
        try:
            max_num = max(max_num, int(str(r['notice_number'] or '').split('-')[-1]))
        except ValueError:
            pass
    return f"NOT-{datetime.now(timezone.utc).year}-{max_num + 1:04d}"


def _build_full_postal_address(est_name: str, est_addr: str, owner_addr: str) -> str:
    ea, oa = (est_addr or '').strip(), (owner_addr or '').strip()
    parts = [p for p in (est_name.strip(), ea) if p] + ([f'Owner Address: {oa}'] if oa and oa.lower() != ea.lower() else [])
    return ', '.join(parts) if parts else 'Address Not Provided'


def sync_postal_notices(actor_user_id: int | None = None, *, run_sweep: bool = False) -> dict[str, int]:
    ensure_tools_schema()
    if run_sweep:
        run_compliance_sweep(actor_user_id)
    today = iso_date_offset(0)
    today_d = datetime.strptime(today, '%Y-%m-%d').date()
    created = flagged = 0
    with db_transaction() as conn:
        grace_days = int(get_rule(conn, 'expired_noc_grace_days', 7))
        def_pen = float(get_rule(conn, 'expired_noc_penalty_amount', 5000))
        dl_days = int(get_rule(conn, 'investigation_deadline_days', 14))
        rows = conn.execute(
            "SELECT n.*, c.full_name as applicant_name, c.phone as owner_phone, c.email as owner_email, c.address as owner_address, e.name as establishment_name, e.address as est_address "
            "FROM noc_records n JOIN customers c ON c.id=n.customer_id JOIN establishments e ON e.id=n.establishment_id "
            "WHERE n.status != 'Superseded' AND (n.status='Expired' OR date(n.expiry_date) < date(?)) ORDER BY n.expiry_date ASC, n.id ASC", (today,),
        ).fetchall()
        for r in rows:
            days_over = max(0, (today_d - datetime.strptime(r['expiry_date'], '%Y-%m-%d').date()).days)
            if days_over <= 0:
                continue
            if r['status'] != 'Expired':
                conn.execute("UPDATE noc_records SET status='Expired' WHERE id=?", (r['id'],))
                flagged += 1
            enf = conn.execute('SELECT id, penalty_amount, investigation_deadline FROM enforcement_cases WHERE noc_id=? ORDER BY id DESC LIMIT 1', (r['id'],)).fetchone()
            pen = conn.execute('SELECT id, amount, due_date FROM penalties WHERE enforcement_case_id=? ORDER BY id DESC LIMIT 1', (enf['id'],)).fetchone() if enf else None
            if days_over <= grace_days and not enf:
                continue
            if not enf and days_over > grace_days:
                cid_case, dl_val = generate_enforcement_case_id(conn), iso_date_offset(dl_days)
                conn.execute("INSERT INTO enforcement_cases (id, customer_id, noc_id, violation_details, penalty_amount, investigation_deadline, status) VALUES (?, ?, ?, ?, ?, ?, 'Open')",
                             (cid_case, r['customer_id'], r['id'], f"NOC {r['noc_number']} expired on {r['expiry_date']} ({days_over} days past expiry, exceeding {grace_days}-day grace period) without renewal.", def_pen, dl_val))
                pid = int(conn.execute("INSERT INTO penalties (customer_id, enforcement_case_id, reason, amount, status, assessed_by, due_date) VALUES (?, ?, ?, ?, 'Assessed', ?, ?)",
                                       (r['customer_id'], cid_case, f"Operating with expired Fire NOC ({r['noc_number']}) past configured grace period", def_pen, actor_user_id, dl_val)).lastrowid)
                log_audit(conn, actor_user_id, 'admin' if actor_user_id else 'system', 'EXPIRED_NOC_ENFORCEMENT_OPENED', 'enforcement_case', cid_case, r['customer_id'], f"Applied penalty {def_pen} for expired NOC {r['noc_number']}")
                enf, pen = {'id': cid_case, 'penalty_amount': def_pen, 'investigation_deadline': dl_val}, {'id': pid, 'amount': def_pen, 'due_date': dl_val}
            existing = conn.execute('SELECT id FROM postal_notices WHERE noc_id=?', (r['id'],)).fetchone()
            if existing:
                conn.execute('UPDATE postal_notices SET days_overdue=?, updated_at=? WHERE id=?', (days_over, utc_now_sql(), existing['id']))
                continue
            nno = _generate_notice_number(conn)
            p_amt = float(pen['amount']) if pen else (float(enf['penalty_amount']) if enf else def_pen)
            comp_dl = (pen['due_date'] if pen else None) or (enf['investigation_deadline'] if enf else None) or iso_date_offset(dl_days)
            conn.execute(
                "INSERT INTO postal_notices (notice_number, noc_id, customer_id, application_id, enforcement_case_id, penalty_id, noc_number, applicant_name, establishment_name, postal_address, contact_phone, contact_email, issue_date, expiry_date, days_overdue, penalty_amount, compliance_deadline, dispatch_status, generated_by) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Generated', ?)",
                (nno, r['id'], r['customer_id'], r['application_id'], enf['id'] if enf else '', pen['id'] if pen else None, r['noc_number'], r['applicant_name'], r['establishment_name'], _build_full_postal_address(r['establishment_name'], r['est_address'], r['owner_address']), r['owner_phone'] or '', r['owner_email'] or '', r['issue_date'], r['expiry_date'], days_over, p_amt, comp_dl, actor_user_id),
            )
            log_audit(conn, actor_user_id, 'admin' if actor_user_id else 'system', 'EXPIRY_NOTICE_GENERATED', 'postal_notice', nno, r['customer_id'], f"Generated expiry notice {nno} for NOC {r['noc_number']} ({days_over} days overdue, penalty {p_amt})")
            created += 1
    return {'flaggedExpired': flagged, 'noticesCreated': created}


def _fetch_register_datasets() -> dict[str, tuple[list[str], list[list[Any]]]]:
    ensure_tools_schema()
    conn = get_connection()
    try:
        app_rows = conn.execute('SELECT a.id, a.customer_id, a.applicant_name, a.contact_phone, a.contact_email, e.name as est_name, e.address as est_addr, e.building_type, e.area_sqft, e.floors, e.occupancy_count, a.type, a.status, a.remarks, a.submitted_at, a.updated_at FROM applications a JOIN establishments e ON e.id=a.establishment_id ORDER BY a.updated_at DESC, a.id DESC').fetchall()
        noc_rows = conn.execute('SELECT n.noc_number, n.customer_id, c.full_name, c.phone, c.email, e.name as est_name, e.address as est_addr, c.address as owner_addr, e.building_type, n.issue_date, n.validity_months, n.expiry_date, n.status, n.application_id FROM noc_records n JOIN customers c ON c.id=n.customer_id JOIN establishments e ON e.id=n.establishment_id ORDER BY n.id DESC').fetchall()
        enf_rows = conn.execute("SELECT ec.id, ec.customer_id, c.full_name, n.noc_number, ec.violation_details, ec.penalty_amount, COALESCE(p.status,'Pending') as pen_status, ec.investigation_deadline, ec.status, ec.escalated, ec.created_at FROM enforcement_cases ec JOIN customers c ON c.id=ec.customer_id LEFT JOIN noc_records n ON n.id=ec.noc_id LEFT JOIN penalties p ON p.enforcement_case_id=ec.id ORDER BY ec.created_at DESC, ec.id DESC").fetchall()
        post_rows = conn.execute('SELECT * FROM postal_notices ORDER BY id DESC').fetchall()
        return {
            'applications': (['Application ID', 'Customer ID', 'Applicant Name', 'Phone', 'Email', 'Establishment Name', 'Establishment Address', 'Building Type', 'Area (sq.ft)', 'Floors', 'Occupancy', 'Type', 'Status', 'Remarks', 'Submitted At', 'Updated At'], [[r['id'], r['customer_id'], r['applicant_name'], r['contact_phone'], r['contact_email'], r['est_name'], r['est_addr'], r['building_type'], r['area_sqft'], r['floors'], r['occupancy_count'], r['type'], r['status'], r['remarks'], r['submitted_at'] or '', r['updated_at']] for r in app_rows]),
            'nocs': (['NOC Number', 'Customer ID', 'Holder Name', 'Phone', 'Email', 'Establishment', 'Complete Postal Address', 'Building Type', 'Issue Date', 'Validity (Months)', 'Expiry Date', 'Status', 'Application ID'], [[r['noc_number'], r['customer_id'], r['full_name'], r['phone'], r['email'], r['est_name'], _build_full_postal_address(r['est_name'], r['est_addr'], r['owner_addr']), r['building_type'], r['issue_date'], r['validity_months'], r['expiry_date'], r['status'], r['application_id']] for r in noc_rows]),
            'enforcement': (['Case ID', 'Customer ID', 'Owner Name', 'NOC Number', 'Violation Details', 'Penalty Amount', 'Penalty Status', 'Deadline', 'Case Status', 'Escalated', 'Created At'], [[r['id'], r['customer_id'], r['full_name'], r['noc_number'] or '', r['violation_details'], r['penalty_amount'], r['pen_status'], r['investigation_deadline'], r['status'], 'Yes' if r['escalated'] else 'No', r['created_at']] for r in enf_rows]),
            'postal_dispatch': (['Notice Number', 'NOC Number', 'Customer ID', 'Applicant Name', 'Establishment Name', 'Complete Postal Address', 'Contact Phone', 'Expiry Date', 'Days Overdue', 'Penalty Amount', 'Compliance Deadline', 'Delivery Status', 'Dispatch Date', 'Postal Service', 'Tracking Number', 'Delivery Date', 'Remarks'], [[r['notice_number'], r['noc_number'], r['customer_id'], r['applicant_name'], r['establishment_name'], r['postal_address'], r['contact_phone'], r['expiry_date'], r['days_overdue'], r['penalty_amount'], r['compliance_deadline'], r['dispatch_status'], r['dispatch_date'], r['postal_service'], r['tracking_number'], r['delivery_date'], r['delivery_remarks']] for r in post_rows]),
        }
    finally:
        conn.close()


def _build_workbook_bytes(sheets: list[tuple[str, list[str], list[list[Any]]]]) -> bytes:
    wb = Workbook()
    fill, font = PatternFill(start_color='B91C1C', end_color='B91C1C', fill_type='solid'), Font(bold=True, color='FFFFFF', size=10)
    for idx, (sheet_name, headers, rows) in enumerate(sheets):
        ws = wb.active if idx == 0 else wb.create_sheet()
        ws.title = sheet_name[:31]
        ws.append(headers)
        for ci, h in enumerate(headers, start=1):
            c = ws.cell(row=1, column=ci)
            c.fill, c.font, c.alignment = fill, font, Alignment(vertical='center', wrap_text=False)
            max_len = max([len(str(h))] + [len('' if r[ci - 1] is None else str(r[ci - 1])) for r in rows[:200]])
            ws.column_dimensions[get_column_letter(ci)].width = min(max(max_len + 3, 12), 46)
        for r in rows:
            ws.append(r)
        ws.freeze_panes = 'A2'
        if rows:
            ws.auto_filter.ref = f'A1:{get_column_letter(len(headers))}{len(rows) + 1}'
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def sync_excel_registers() -> dict[str, int]:
    datasets, reg_dir, counts = _fetch_register_datasets(), get_registers_dir(), {}
    with _EXCEL_LOCK:
        for spec in REGISTER_SPECS:
            headers, rows = datasets[spec['key']]
            tmp = reg_dir / f".{spec['file']}.tmp"
            tmp.write_bytes(_build_workbook_bytes([(spec['sheet'], headers, rows)]))
            os.replace(tmp, reg_dir / spec['file'])
            counts[spec['key']] = len(rows)
    return counts


def sync_all_sidecar_data(actor_user_id: int | None = None, *, run_sweep: bool = False) -> None:
    sync_postal_notices(actor_user_id, run_sweep=run_sweep)
    sync_excel_registers()


def _import_excel_rows(auth_user: dict[str, Any], raw_bytes: bytes, file_name: str) -> dict[str, Any]:
    user = require_role(auth_user, 'admin')
    if not file_name.lower().endswith(('.xlsx', '.xlsm')):
        raise ValueError('Upload a valid Excel workbook (.xlsx).')
    try:
        raw_rows = list(load_workbook(io.BytesIO(raw_bytes), data_only=True).active.iter_rows(values_only=True))
    except Exception as exc:
        raise ValueError(f'Could not read Excel workbook: {exc}')
    if len(raw_rows) < 2:
        raise ValueError('Excel sheet must contain a header row and at least one data row.')
    headers = [str(h or '').strip().lower().replace(' ', '_').replace('-', '_') for h in raw_rows[0]]
    col = lambda rd, *aliases, default='': next((str(rd[a]).strip() for a in aliases if rd.get(a) is not None and str(rd[a]).strip() != ''), str(default))
    inserted, skipped, errors = 0, 0, []
    with db_transaction() as conn:
        for rnum, vals in enumerate(raw_rows[1:], start=2):
            if not any(v is not None and str(v).strip() != '' for v in vals):
                continue
            rd = {headers[i]: vals[i] for i in range(min(len(headers), len(vals))) if headers[i]}
            name, email, phone = col(rd, 'applicant_name', 'owner_name', 'full_name', 'name'), col(rd, 'email', 'contact_email').lower(), col(rd, 'phone', 'contact_phone', default='9800000000')
            own_addr, est_name = col(rd, 'owner_address', 'postal_address', 'address'), col(rd, 'establishment_name', 'building_name', 'establishment')
            est_addr = col(rd, 'establishment_address', 'premises_address', 'address') or own_addr
            if not name or not email or not est_name or not est_addr:
                errors.append(f'Row {rnum}: missing required applicant_name, email, establishment_name, or address.')
                skipped += 1
                continue
            try:
                area, floors, occ = max(100, int(float(col(rd, 'area_sqft', 'area', default='1200')))), max(1, int(float(col(rd, 'floors', default='2')))), max(1, int(float(col(rd, 'occupancy_count', 'occupancy', default='40'))))
            except ValueError:
                errors.append(f'Row {rnum}: area_sqft, floors, and occupancy_count must be numeric.')
                skipped += 1
                continue
            nno, idate, edate = col(rd, 'noc_number'), col(rd, 'issue_date')[:10], col(rd, 'expiry_date')[:10]
            if nno and conn.execute('SELECT 1 FROM noc_records WHERE noc_number=?', (nno,)).fetchone():
                errors.append(f'Row {rnum}: skipped existing NOC number {nno}.')
                skipped += 1
                continue
            urow = conn.execute('SELECT id FROM users WHERE email=?', (email,)).fetchone()
            if urow:
                crow = conn.execute('SELECT id FROM customers WHERE user_id=?', (urow['id'],)).fetchone()
                if not crow:
                    errors.append(f'Row {rnum}: email {email} belongs to non-customer staff account.')
                    skipped += 1
                    continue
                cust_id = crow['id']
            else:
                uid = int(conn.execute("INSERT INTO users (email, password_hash, role, name, phone) VALUES (?, ?, 'customer', ?, ?)", (email, hash_password(secrets.token_urlsafe(10)), name, phone)).lastrowid)
                cust_id = generate_customer_id(conn)
                conn.execute('INSERT INTO customers (id, user_id, full_name, email, phone, address) VALUES (?, ?, ?, ?, ?, ?)', (cust_id, uid, name, email, phone, own_addr or est_addr))
            erow = conn.execute('SELECT id FROM establishments WHERE customer_id=? AND LOWER(name)=LOWER(?) LIMIT 1', (cust_id, est_name)).fetchone()
            est_id = int(erow['id']) if erow else int(conn.execute('INSERT INTO establishments (customer_id, name, address, building_type, building_usage, area_sqft, floors, occupancy_count, safety_arrangements) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)', (cust_id, est_name, est_addr, col(rd, 'building_type', default='Commercial'), col(rd, 'building_usage', 'usage', default='Commercial / General'), area, floors, occ, col(rd, 'safety_arrangements', default='Standard Fire Safety Equipment'))).lastrowid)
            raw_st = col(rd, 'status', 'application_status', default='Application Submitted')
            app_st = 'NOC Issued' if (nno and idate and edate) else (raw_st if raw_st in VALID_IMPORT_APP_STATUSES else 'Application Submitted')
            app_id, now_sql = generate_application_id(conn), utc_now_sql()
            conn.execute('INSERT INTO applications (id, customer_id, establishment_id, type, status, applicant_name, contact_phone, contact_email, remarks, submitted_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', (app_id, cust_id, est_id, 'renewal' if col(rd, 'type', 'application_type', default='new').lower() == 'renewal' else 'new', app_st, name, phone, email, f'Imported from Excel ({file_name})', None if app_st == 'Draft' else now_sql, now_sql))
            if nno and idate and edate:
                try:
                    vm = max(1, int(float(col(rd, 'validity_months', default='12'))))
                    datetime.strptime(idate, '%Y-%m-%d'); datetime.strptime(edate, '%Y-%m-%d')
                except ValueError:
                    errors.append(f'Row {rnum}: invalid issue_date/expiry_date (use YYYY-MM-DD).')
                    raise
                nst = col(rd, 'noc_status', default='Active')
                conn.execute('INSERT INTO noc_records (noc_number, customer_id, application_id, establishment_id, issue_date, validity_months, expiry_date, status, issued_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)', (nno, cust_id, app_id, est_id, idate, vm, edate, nst if nst in ('Active', 'Expiring Soon', 'Expired', 'Superseded') else 'Active', user['id']))
            inserted += 1
        log_audit(conn, user['id'], 'admin', 'EXCEL_RECORDS_IMPORTED', 'excel_import', file_name, None, f'Imported {inserted} row(s), skipped {skipped} from {file_name}')
    sync_all_sidecar_data(user['id'], run_sweep=True)
    return {'inserted': inserted, 'skipped': skipped, 'errors': errors}


def _load_font(size: int, bold: bool = False) -> Any:
    for path in (['/System/Library/Fonts/Supplemental/Arial Bold.ttf', '/System/Library/Fonts/Helvetica.ttc'] if bold else ['/System/Library/Fonts/Supplemental/Arial.ttf', '/System/Library/Fonts/Helvetica.ttc']):
        if os.path.isfile(path):
            try:
                return ImageFont.truetype(path, size=size)
            except Exception:
                pass
    return ImageFont.load_default()


def _render_notice_page_image(notice: dict[str, Any], page_num: int, total_pages: int) -> Image.Image:
    W, H = 1240, 1754
    img = Image.new('RGB', (W, H), '#FFFFFF')
    d = ImageDraw.Draw(img)
    f_t, f_s, f_h2, f_b, f_m, f_sm = _load_font(34, True), _load_font(20), _load_font(24, True), _load_font(21, True), _load_font(20), _load_font(17)
    d.rectangle([0, 0, W, 18], fill='#B91C1C'); d.rectangle([58, 52, W - 58, H - 58], outline='#1F2937', width=2)
    for y_pos, txt, col, fn in ((82, 'KARNATAKA FIRE & EMERGENCY SERVICES — BELAGAVI DIVISION', '#B91C1C', f_b), (118, 'OFFICIAL STATUTORY NOTICE: EXPIRED FIRE SAFETY NOC & PENALTY', '#111827', f_t), (165, 'Issued Under Fire Prevention & Life Safety Compliance Rules (For Physical Postal Dispatch)', '#4B5563', f_s)):
        d.text((90, y_pos), txt, fill=col, font=fn)
    d.line([(90, 204), (W - 90, 204)], fill='#D1D5DB', width=2)
    d.text((90, 224), f"Notice No: {notice['notice_number']}", fill='#111827', font=f_b); d.text((510, 224), f"Generated Date: {str(notice['generated_at'])[:10]}", fill='#111827', font=f_m)
    if notice.get('enforcement_case_id'):
        d.text((880, 224), f"Case Ref: {notice['enforcement_case_id']}", fill='#991B1B', font=f_b)
    y = 278
    d.rectangle([90, y, W - 90, y + 235], fill='#F9FAFB', outline='#9CA3AF', width=2); d.rectangle([90, y, W - 90, y + 40], fill='#1F2937')
    d.text((110, y + 8), 'TO (DISPATCH BY REGISTERED POST AD / SPEED POST)', fill='#FFFFFF', font=f_b)
    d.text((110, y + 54), f"{notice['applicant_name']}  (Owner ID: {notice['customer_id']})", fill='#111827', font=f_h2)
    ay = y + 88
    for line in textwrap.wrap(notice['postal_address'], width=74)[:3]:
        d.text((110, ay), line, fill='#1F2937', font=f_m); ay += 28
    d.text((110, y + 198), f"Phone: {notice.get('contact_phone') or '—'}    |    Email: {notice.get('contact_email') or '—'}", fill='#4B5563', font=f_sm)
    d.text((90, 548), f"Subject: Statutory Notice for Non-Renewal of Expired Fire NOC ({notice['noc_number']})", fill='#111827', font=f_h2)
    rows_tbl = [('Establishment Name', notice['establishment_name']), ('Expired NOC Number', f"{notice['noc_number']}  (App Ref: {notice['application_id']})"), ('Original Issue Date', notice['issue_date']), ('NOC Expiry Date', f"{notice['expiry_date']}  ({notice['days_overdue']} day(s) overdue)"), ('Assessed Administrative Penalty', f"INR {float(notice['penalty_amount'] or 0):,.2f}"), ('Mandatory Compliance Deadline', f"{notice['compliance_deadline']}  (Strict Statutory Cutoff)")]
    y = 602
    for idx, (k, v) in enumerate(rows_tbl):
        ry = y + idx * 48
        d.rectangle([90, ry, 470, ry + 48], fill='#F3F4F6', outline='#D1D5DB', width=1); d.rectangle([470, ry, W - 90, ry + 48], fill='#FFFFFF', outline='#D1D5DB', width=1)
        d.text((106, ry + 12), k, fill='#374151', font=f_b)
        urg = any(w in k for w in ('Deadline', 'Penalty', 'Expiry'))
        d.text((488, ry + 12), str(v), fill='#991B1B' if urg else '#111827', font=f_b if urg else f_m)
    y += len(rows_tbl) * 48 + 36
    for para in [
        f"1. Fire safety compliance records show that Fire Safety No Objection Certificate (NOC) No. {notice['noc_number']} issued to {notice['establishment_name']} expired on {notice['expiry_date']} and has remained unrenewed for {notice['days_overdue']} day(s), exceeding the prescribed renewal grace period.",
        f"2. Operating a building with an expired Fire NOC poses a serious risk to occupant life safety. Pursuant to applicable Fire Safety Rules, an administrative penalty of INR {float(notice['penalty_amount'] or 0):,.2f} has been assessed against Customer ID {notice['customer_id']}.",
        f"3. You are hereby directed on or before {notice['compliance_deadline']} to: (a) remit the assessed penalty, (b) ensure all extinguishers, alarms, hydrants, and emergency exits are functional and unobstructed, and (c) submit a Fire NOC Renewal Application.",
        '4. Failure to comply within the stipulated deadline will result in enforcement proceedings and reporting to municipal licensing authorities.',
    ]:
        for line in textwrap.wrap(para, width=92):
            d.text((90, y), line, fill='#1F2937', font=f_m); y += 28
        y += 18
    sig_y = H - 255
    d.line([(90, sig_y - 20), (W - 90, sig_y - 20)], fill='#D1D5DB', width=2)
    for x, dy, txt, col, fn in ((90, 0, 'POSTAL DISPATCH OFFICE RECORD', '#4B5563', f_b), (90, 32, f"Dispatch Status: {notice['dispatch_status']}", '#111827', f_m), (90, 62, f"Service / Tracking: {notice.get('postal_service') or 'Pending'} | {notice.get('tracking_number') or '—'}", '#4B5563', f_sm), (90, 92, 'Return Undelivered To: Office of District Fire Officer, Belagavi Zone', '#4B5563', f_sm), (W - 430, 0, 'BY ORDER OF COMPETENT AUTHORITY', '#111827', f_b), (W - 430, 62, '____________________________________', '#6B7280', f_m), (W - 430, 92, 'District Fire Safety & Compliance Officer', '#111827', f_b), (W - 430, 120, 'Karnataka Fire & Emergency Services (Belagavi)', '#4B5563', f_sm)):
        d.text((x, sig_y + dy), txt, fill=col, font=fn)
    d.text((90, H - 95), f"System Generated Notice ({notice['notice_number']})  |  Verified Register Record", fill='#6B7280', font=f_sm)
    d.text((W - 190, H - 95), f'Page {page_num} of {total_pages}', fill='#6B7280', font=f_sm)
    return img


def render_notices_pdf_bytes(notices: list[dict[str, Any]]) -> bytes:
    if not notices:
        raise ValueError('Select at least one expiry notice to generate PDF.')
    pages = [_render_notice_page_image(n, idx, len(notices)) for idx, n in enumerate(notices, start=1)]
    buf = io.BytesIO()
    pages[0].save(buf, format='PDF', resolution=150.0, save_all=len(pages) > 1, append_images=pages[1:] if len(pages) > 1 else [])
    return buf.getvalue()


def build_tools_context(import_summary: dict[str, Any] | None = None) -> dict[str, Any]:
    ensure_tools_schema()
    reg_dir, datasets = get_registers_dir(), _fetch_register_datasets()
    registers = [{**s, 'count': len(datasets[s['key']][1]), 'col_count': len(datasets[s['key']][0]), 'last_synced': datetime.fromtimestamp((reg_dir / s['file']).stat().st_mtime).strftime('%Y-%m-%d %H:%M:%S') if (reg_dir / s['file']).is_file() else 'Not synced yet', 'size_kb': f"{(reg_dir / s['file']).stat().st_size / 1024:.1f} KB" if (reg_dir / s['file']).is_file() else '—'} for s in REGISTER_SPECS]
    conn = get_connection()
    try:
        return {'registers': registers, 'notices': rows_to_dicts(conn.execute('SELECT * FROM postal_notices ORDER BY id DESC').fetchall()), 'postal_statuses': POSTAL_STATUSES, 'postal_services': POSTAL_SERVICES, 'grace_days': int(get_rule(conn, 'expired_noc_grace_days', 7)), 'default_penalty': float(get_rule(conn, 'expired_noc_penalty_amount', 5000)), 'import_summary': import_summary}
    finally:
        conn.close()


def _render_registers_panel(request: Request, user: dict[str, Any], *, banner: str = '', error: str = '', import_summary: dict[str, Any] | None = None) -> HTMLResponse:
    from frontend.web.admin_routes import _build_admin_context
    ctx = {**_build_admin_context(user, section='registers'), **build_tools_context(import_summary=import_summary)}
    if not request.headers.get('HX-Request'):
        ctx.update({'flash_banner': banner, 'flash_error': error})
        return templates.TemplateResponse(request, 'admin/portal.html', ctx)
    return HTMLResponse(content=templates.get_template('admin/registers_notices.html').render({'request': request, **ctx}) + templates.get_template('admin/sidebar_oob.html').render({'request': request, **ctx}) + render_flash_oob(banner, error))


def _require_admin_user(request: Request) -> tuple[dict[str, Any] | None, Response | None]:
    user = get_session_user(request, 'admin')
    if not user:
        return None, unauthorized_response(request, '/admin')
    if user.get('role') != 'admin':
        return None, HTMLResponse(render_flash_oob(error='Headquarters Admin role is required for Excel registers & postal dispatch.'), status_code=403)
    return user, None


def _tools_action(request: Request, fn: Callable[[dict[str, Any]], tuple[str, dict[str, Any] | None]]) -> Response:
    user, err = _require_admin_user(request)
    if err or not user:
        return err  # type: ignore[return-value]
    try:
        banner, imp = fn(user)
        return _render_registers_panel(request, user, banner=banner, import_summary=imp)
    except Exception as exc:
        return _render_registers_panel(request, user, error=str(exc))


@router.get('/admin/tools/excel/template')
def admin_download_excel_template(request: Request) -> Response:
    _, err = _require_admin_user(request)
    if err:
        return err
    headers = ['applicant_name', 'email', 'phone', 'owner_address', 'establishment_name', 'establishment_address', 'building_type', 'building_usage', 'area_sqft', 'floors', 'occupancy_count', 'application_type', 'status', 'noc_number', 'issue_date', 'validity_months', 'expiry_date', 'noc_status']
    sample = [['Dr. Ramesh Patil', 'safety@shreehospital.in', '9845011223', 'Tilakwadi, Belagavi 590006', 'Shree Care Hospital', 'Plot 14, College Road, Tilakwadi, Belagavi 590006', 'Institutional / Healthcare', 'Private Hospital (3 Floors)', 4500, 3, 120, 'new', 'NOC Issued', 'NOC-HIST-2024-101', '2024-01-10', 12, '2025-01-10', 'Expired']]
    return StreamingResponse(io.BytesIO(_build_workbook_bytes([('Import_Template', headers, sample)])), media_type=_XLSX_MIME, headers={'Content-Disposition': 'attachment; filename="fire_noc_import_template.xlsx"'})


@router.get('/admin/tools/excel/export/{register_key}')
def admin_export_excel(request: Request, register_key: str) -> Response:
    _, err = _require_admin_user(request)
    if err:
        return err
    sync_all_sidecar_data(None, run_sweep=False)
    datasets = _fetch_register_datasets()
    if register_key == 'all':
        raw, fname = _build_workbook_bytes([(s['sheet'], *datasets[s['key']]) for s in REGISTER_SPECS]), f'fire_noc_all_registers_{iso_date_offset(0)}.xlsx'
    else:
        spec = next((s for s in REGISTER_SPECS if s['key'] == register_key), None)
        if not spec:
            raise HTTPException(status_code=404, detail='Unknown register export type.')
        raw, fname = _build_workbook_bytes([(spec['sheet'], *datasets[spec['key']])]), spec['file']
    return StreamingResponse(io.BytesIO(raw), media_type=_XLSX_MIME, headers={'Content-Disposition': f'attachment; filename="{fname}"'})


@router.post('/admin/tools/excel/sync', response_class=HTMLResponse)
def admin_manual_excel_sync(request: Request) -> Response:
    def _do(u: dict[str, Any]) -> tuple[str, None]:
        sync_all_sidecar_data(u['id'], run_sweep=False); c = sync_excel_registers()
        return f"Synchronized 4 Excel registers on disk: {c['applications']} applications, {c['nocs']} NOCs, {c['enforcement']} enforcement cases, {c['postal_dispatch']} postal notices.", None
    return _tools_action(request, _do)


@router.post('/admin/tools/excel/import', response_class=HTMLResponse)
async def admin_import_excel(request: Request, file: UploadFile = File(...)) -> Response:
    user, err = _require_admin_user(request)
    if err or not user:
        return err  # type: ignore[return-value]
    try:
        raw = await file.read()
        if not raw:
            raise ValueError('Uploaded Excel file is empty.')
        summary = _import_excel_rows(user, raw, file.filename or 'upload.xlsx')
        return _render_registers_panel(request, user, banner=f"Excel import complete: {summary['inserted']} record(s) imported, {summary['skipped']} skipped.", import_summary=summary)
    except Exception as exc:
        return _render_registers_panel(request, user, error=str(exc))


@router.post('/admin/tools/notices/scan', response_class=HTMLResponse)
def admin_scan_expired_notices(request: Request) -> Response:
    def _do(u: dict[str, Any]) -> tuple[str, None]:
        res = sync_postal_notices(u['id'], run_sweep=True); sync_excel_registers()
        return f"Expired NOC check complete: {res['flaggedExpired']} NOC(s) newly marked Expired, {res['noticesCreated']} official postal notice(s) generated and synced.", None
    return _tools_action(request, _do)


@router.get('/admin/tools/notices/{notice_id}/pdf')
def admin_download_single_notice_pdf(request: Request, notice_id: int, inline: int = 0) -> Response:
    _, err = _require_admin_user(request)
    if err:
        return err
    ensure_tools_schema()
    conn = get_connection()
    try:
        row = conn.execute('SELECT * FROM postal_notices WHERE id=?', (notice_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail='Notice record not found.')
        notice = dict(row)
    finally:
        conn.close()
    return Response(content=render_notices_pdf_bytes([notice]), media_type='application/pdf', headers={'Content-Disposition': f"{'inline' if inline == 1 else 'attachment'}; filename=\"{notice['notice_number']}.pdf\""})


@router.get('/admin/tools/notices/{notice_id}/preview', response_class=HTMLResponse)
def admin_preview_notice_modal(request: Request, notice_id: int) -> Response:
    _, err = _require_admin_user(request)
    if err:
        return err  # type: ignore[return-value]
    ensure_tools_schema()
    conn = get_connection()
    try:
        row = conn.execute('SELECT id, notice_number, applicant_name, establishment_name FROM postal_notices WHERE id=?', (notice_id,)).fetchone()
        if not row:
            return HTMLResponse('<div class="gov-alert gov-alert-error">Notice not found.</div>')
        n = dict(row)
    finally:
        conn.close()
    return HTMLResponse(f'<dialog open id="preview-dialog"><article class="gov-modal"><header><div><strong>Expiry Notice Preview &mdash; <code>{n["notice_number"]}</code></strong><br><small>{n["applicant_name"]} &middot; {n["establishment_name"]}</small></div><div class="gov-actions"><a href="/admin/tools/notices/{n["id"]}/pdf" role="button" download="{n["notice_number"]}.pdf">Download Printable PDF</a><button type="button" class="outline secondary" onclick="closePreviewModal()">Close</button></div></header><iframe src="/admin/tools/notices/{n["id"]}/pdf?inline=1#view=FitH" title="{n["notice_number"]}" class="gov-pdf-frame"></iframe></article></dialog>')


@router.post('/admin/tools/notices/bulk-pdf')
async def admin_download_bulk_notices_pdf(request: Request) -> Response:
    _, err = _require_admin_user(request)
    if err:
        return err
    ensure_tools_schema()
    form = await request.form()
    scope, ids = str(form.get('scope') or 'selected'), [int(v) for v in form.getlist('notice_ids') if str(v).isdigit()]
    conn = get_connection()
    try:
        if scope == 'all_pending':
            rows = conn.execute("SELECT * FROM postal_notices WHERE dispatch_status IN ('Generated','Returned / Undelivered') ORDER BY id ASC").fetchall()
        elif ids:
            rows = conn.execute(f"SELECT * FROM postal_notices WHERE id IN ({','.join('?' for _ in ids)}) ORDER BY id ASC", ids).fetchall()
        else:
            rows = conn.execute('SELECT * FROM postal_notices ORDER BY id ASC').fetchall()
        notices = [dict(r) for r in rows]
    finally:
        conn.close()
    if not notices:
        raise HTTPException(status_code=400, detail='No notices matched for bulk PDF generation.')
    return Response(content=render_notices_pdf_bytes(notices), media_type='application/pdf', headers={'Content-Disposition': f'attachment; filename="bulk_expiry_notices_{iso_date_offset(0)}.pdf"'})


@router.post('/admin/tools/notices/{notice_id}/dispatch', response_class=HTMLResponse)
def admin_update_postal_dispatch(request: Request, notice_id: int, dispatch_status: str = Form(...), dispatch_date: str = Form(''), postal_service: str = Form(''), tracking_number: str = Form(''), delivery_date: str = Form(''), delivery_remarks: str = Form('')) -> Response:
    def _do(u: dict[str, Any]) -> tuple[str, None]:
        if dispatch_status not in POSTAL_STATUSES:
            raise ValueError('Invalid postal delivery status.')
        ensure_tools_schema()
        with db_transaction() as conn:
            row = conn.execute('SELECT * FROM postal_notices WHERE id=?', (notice_id,)).fetchone()
            if not row:
                raise LookupError('Postal notice record not found.')
            eff_disp = dispatch_date.strip() or (iso_date_offset(0) if dispatch_status in ('Dispatched', 'In Transit', 'Delivered') else '')
            eff_deliv = delivery_date.strip() or (iso_date_offset(0) if dispatch_status == 'Delivered' else '')
            conn.execute('UPDATE postal_notices SET dispatch_status=?, dispatch_date=?, postal_service=?, tracking_number=?, delivery_date=?, delivery_remarks=?, updated_at=? WHERE id=?', (dispatch_status, eff_disp, postal_service.strip(), tracking_number.strip(), eff_deliv, delivery_remarks.strip(), utc_now_sql(), notice_id))
            log_audit(conn, u['id'], 'admin', 'POSTAL_DISPATCH_UPDATED', 'postal_notice', row['notice_number'], row['customer_id'], f"Status={dispatch_status}, Service={postal_service.strip() or '—'}, Tracking={tracking_number.strip() or '—'}")
        sync_excel_registers()
        return f"Updated dispatch register for Notice {row['notice_number']} -> {dispatch_status}.", None
    return _tools_action(request, _do)
