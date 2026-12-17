import calendar
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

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


def rows_to_dicts(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    return [dict(r) for r in rows]


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    derived = hashlib.scrypt(
        password.encode('utf-8'),
        salt=salt.encode('utf-8'),
        n=16384,
        r=8,
        p=1,
        dklen=64,
    ).hex()
    return f'{salt}:{derived}'


def verify_password(password: str, stored_hash: str) -> bool:
    parts = (stored_hash or '').split(':')
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return False
    salt, key_hex = parts
    try:
        key_bytes = bytes.fromhex(key_hex)
    except ValueError:
        return False
    derived = hashlib.scrypt(
        password.encode('utf-8'),
        salt=salt.encode('utf-8'),
        n=16384,
        r=8,
        p=1,
        dklen=64,
    )
    if len(derived) != len(key_bytes):
        return False
    return hmac.compare_digest(derived, key_bytes)


def iso_date_offset(days_offset: int) -> str:
    d = datetime.now(timezone.utc).date() + timedelta(days=days_offset)
    return d.isoformat()


def add_months(iso_date: str, months: int) -> str:
    d = datetime.strptime(iso_date, '%Y-%m-%d').date()
    total_months = (d.year * 12 + (d.month - 1)) + int(months)
    year = total_months // 12
    month = (total_months % 12) + 1
    max_day = calendar.monthrange(year, month)[1]
    day = min(d.day, max_day)
    return f'{year:04d}-{month:02d}-{day:02d}'


def utc_now_sql() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def init_database() -> None:
    conn = get_connection()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              email TEXT NOT NULL UNIQUE,
              password_hash TEXT NOT NULL,
              role TEXT NOT NULL CHECK(role IN ('customer', 'officer', 'admin')),
              name TEXT NOT NULL,
              phone TEXT NOT NULL DEFAULT '',
              created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS password_resets (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
              token_hash TEXT NOT NULL UNIQUE,
              expires_at TEXT NOT NULL,
              used INTEGER NOT NULL DEFAULT 0,
              created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS customers (
              id TEXT PRIMARY KEY,
              user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
              full_name TEXT NOT NULL,
              email TEXT NOT NULL,
              phone TEXT NOT NULL,
              address TEXT NOT NULL DEFAULT '',
              created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS officers (
              id TEXT PRIMARY KEY,
              user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
              badge_number TEXT NOT NULL UNIQUE,
              name TEXT NOT NULL,
              designation TEXT NOT NULL,
              email TEXT NOT NULL,
              phone TEXT NOT NULL,
              zone TEXT NOT NULL,
              active INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS establishments (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              name TEXT NOT NULL,
              address TEXT NOT NULL,
              building_type TEXT NOT NULL,
              building_usage TEXT NOT NULL,
              area_sqft INTEGER NOT NULL,
              floors INTEGER NOT NULL,
              occupancy_count INTEGER NOT NULL,
              safety_arrangements TEXT NOT NULL,
              created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS applications (
              id TEXT PRIMARY KEY,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              establishment_id INTEGER NOT NULL REFERENCES establishments(id) ON DELETE CASCADE,
              type TEXT NOT NULL CHECK(type IN ('new', 'renewal')),
              status TEXT NOT NULL CHECK(status IN (
                'Draft',
                'Application Submitted',
                'Under Document Verification',
                'Document Corrections Required',
                'Documents Verified',
                'Physical Verification Pending',
                'Physical Appointment Booked',
                'First Inspection Report Submitted',
                'First Inspection Corrections Required',
                'Equipment Installation Pending',
                'Readiness & Training Verification Pending',
                'Second Inspection Pending',
                'Second Appointment Booked',
                'Second Inspection Unsuccessful',
                'Second Inspection Corrections Required',
                'Physical Inspection Completed',
                'Physical Inspection Unsuccessful',
                'Final Inspection Report Submitted',
                'Final Inspection Approved',
                'Final Inspection Rejected',
                'Pending Final Headquarters Approval',
                'NOC Approved',
                'NOC Issued',
                'NOC Issuance Rejected',
                'Rejected'
              )),
              applicant_name TEXT NOT NULL,
              contact_phone TEXT NOT NULL,
              contact_email TEXT NOT NULL,
              building_details_json TEXT NOT NULL DEFAULT '{}',
              remarks TEXT NOT NULL DEFAULT '',
              doc_verified_by INTEGER REFERENCES users(id),
              doc_verified_at TEXT,
              equipment_readiness_confirmed INTEGER NOT NULL DEFAULT 0,
              equipment_readiness_at TEXT,
              equipment_readiness_notes TEXT NOT NULL DEFAULT '',
              equipment_readiness_verified INTEGER NOT NULL DEFAULT 0,
              equipment_readiness_verified_by INTEGER REFERENCES users(id),
              equipment_readiness_verified_at TEXT,
              equipment_readiness_verifier_remarks TEXT NOT NULL DEFAULT '',
              noc_initiated_by INTEGER REFERENCES users(id),
              noc_initiated_at TEXT,
              noc_initiation_remarks TEXT NOT NULL DEFAULT '',
              hq_reviewed_by INTEGER REFERENCES users(id),
              hq_reviewed_at TEXT,
              hq_review_remarks TEXT NOT NULL DEFAULT '',
              submitted_at TEXT,
              updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS application_documents (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              category TEXT NOT NULL,
              file_name TEXT NOT NULL,
              mime_type TEXT NOT NULL,
              file_size INTEGER NOT NULL,
              storage_path TEXT NOT NULL,
              status TEXT NOT NULL DEFAULT 'Uploaded' CHECK(status IN ('Uploaded', 'Verified', 'Deficient')),
              reviewer_note TEXT NOT NULL DEFAULT '',
              uploaded_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS appointments (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
              activity_type TEXT NOT NULL CHECK(activity_type IN ('hq_verification', 'physical_inspection')),
              inspection_stage INTEGER NOT NULL DEFAULT 1,
              slot_date TEXT NOT NULL,
              slot_time TEXT NOT NULL,
              status TEXT NOT NULL DEFAULT 'Scheduled' CHECK(status IN ('Scheduled', 'Completed', 'Cancelled', 'Rescheduled')),
              officer_id TEXT REFERENCES officers(id),
              notes TEXT NOT NULL DEFAULT '',
              created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS officer_assignments (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              officer_id TEXT NOT NULL REFERENCES officers(id),
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              application_id TEXT REFERENCES applications(id),
              assignment_type TEXT NOT NULL CHECK(assignment_type IN ('inspection', 'follow_up', 'enforcement')),
              assigned_by INTEGER NOT NULL REFERENCES users(id),
              assigned_at TEXT NOT NULL DEFAULT (datetime('now')),
              appointment_date TEXT,
              status TEXT NOT NULL DEFAULT 'Assigned' CHECK(status IN ('Assigned', 'In Progress', 'Completed'))
            );

            CREATE TABLE IF NOT EXISTS inspections (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              application_id TEXT REFERENCES applications(id),
              appointment_id INTEGER REFERENCES appointments(id),
              officer_id TEXT NOT NULL REFERENCES officers(id),
              inspection_stage INTEGER NOT NULL DEFAULT 1,
              scheduled_date TEXT NOT NULL,
              status TEXT NOT NULL DEFAULT 'Scheduled' CHECK(status IN ('Scheduled', 'Completed', 'Failed', 'Successful', 'Unsuccessful')),
              created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS first_inspection_reports (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              inspection_id INTEGER NOT NULL UNIQUE REFERENCES inspections(id) ON DELETE CASCADE,
              application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              officer_id TEXT NOT NULL REFERENCES officers(id),
              inspection_date TEXT NOT NULL,
              building_length_ft REAL NOT NULL CHECK(building_length_ft > 0),
              building_width_ft REAL NOT NULL CHECK(building_width_ft > 0),
              building_height_ft REAL NOT NULL CHECK(building_height_ft > 0),
              total_area_sqft REAL NOT NULL CHECK(total_area_sqft > 0),
              floor_count INTEGER NOT NULL CHECK(floor_count > 0),
              floor_details TEXT NOT NULL,
              usage_details TEXT NOT NULL,
              occupancy_details TEXT NOT NULL,
              safety_assessment TEXT NOT NULL,
              inspection_observations TEXT NOT NULL,
              customer_instructions TEXT NOT NULL DEFAULT '',
              officer_remarks TEXT NOT NULL,
              hq_status TEXT NOT NULL DEFAULT 'Pending HQ Review' CHECK(hq_status IN ('Pending HQ Review', 'Approved', 'Rejected', 'Additional Info Required')),
              hq_reviewed_by INTEGER REFERENCES users(id),
              hq_reviewed_at TEXT,
              hq_remarks TEXT NOT NULL DEFAULT '',
              submitted_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS equipment_recommendations (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              first_report_id INTEGER NOT NULL REFERENCES first_inspection_reports(id) ON DELETE CASCADE,
              application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              equipment_name TEXT NOT NULL,
              category TEXT NOT NULL,
              required_quantity INTEGER NOT NULL CHECK(required_quantity > 0),
              installed_quantity INTEGER NOT NULL DEFAULT 0 CHECK(installed_quantity >= 0),
              installation_location TEXT NOT NULL,
              specifications TEXT NOT NULL DEFAULT '',
              customer_status TEXT NOT NULL DEFAULT 'Pending' CHECK(customer_status IN ('Pending', 'In Progress', 'Installed', 'Verified', 'Deficient')),
              customer_notes TEXT NOT NULL DEFAULT '',
              officer_verified_installed INTEGER NOT NULL DEFAULT 0,
              officer_condition TEXT NOT NULL DEFAULT '',
              officer_accessible INTEGER NOT NULL DEFAULT 0,
              officer_location_verified INTEGER NOT NULL DEFAULT 0,
              officer_verification_notes TEXT NOT NULL DEFAULT '',
              updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS fire_safety_training_records (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              trainee_name TEXT NOT NULL,
              trainee_role TEXT NOT NULL DEFAULT 'Designated Safety Representative',
              training_provider TEXT NOT NULL DEFAULT '',
              training_percentage REAL NOT NULL CHECK(training_percentage >= 0 AND training_percentage <= 100),
              completion_date TEXT NOT NULL,
              completion_status TEXT NOT NULL DEFAULT 'Submitted for Verification' CHECK(completion_status IN ('Not Started', 'Submitted for Verification', 'Verified', 'Rejected')),
              evidence_file_name TEXT NOT NULL DEFAULT '',
              evidence_mime_type TEXT NOT NULL DEFAULT '',
              evidence_file_size INTEGER NOT NULL DEFAULT 0,
              evidence_storage_path TEXT NOT NULL DEFAULT '',
              verified_by INTEGER REFERENCES users(id),
              verified_at TEXT,
              verifier_remarks TEXT NOT NULL DEFAULT '',
              officer_trial_verified INTEGER NOT NULL DEFAULT 0,
              officer_trial_notes TEXT NOT NULL DEFAULT '',
              submitted_at TEXT NOT NULL DEFAULT (datetime('now')),
              updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS final_inspection_reports (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              inspection_id INTEGER NOT NULL UNIQUE REFERENCES inspections(id) ON DELETE CASCADE,
              application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              officer_id TEXT NOT NULL REFERENCES officers(id),
              trial_date TEXT NOT NULL,
              trial_time TEXT NOT NULL,
              customer_participant_name TEXT NOT NULL,
              customer_understood_procedures INTEGER NOT NULL DEFAULT 0,
              equipment_verification_summary TEXT NOT NULL,
              practical_trial_results TEXT NOT NULL,
              training_verification_summary TEXT NOT NULL,
              officer_observations TEXT NOT NULL,
              final_recommendations TEXT NOT NULL,
              outcome TEXT NOT NULL CHECK(outcome IN ('Successful', 'Unsuccessful')),
              hq_status TEXT NOT NULL DEFAULT 'Pending HQ Review' CHECK(hq_status IN ('Pending HQ Review', 'Approved', 'Rejected', 'Additional Evidence Required')),
              hq_reviewed_by INTEGER REFERENCES users(id),
              hq_reviewed_at TEXT,
              hq_remarks TEXT NOT NULL DEFAULT '',
              submitted_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS inspection_evidence (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              inspection_id INTEGER REFERENCES inspections(id) ON DELETE CASCADE,
              recommendation_id INTEGER REFERENCES equipment_recommendations(id) ON DELETE SET NULL,
              evidence_stage TEXT NOT NULL CHECK(evidence_stage IN (
                'first_inspection_photo',
                'customer_equipment_photo',
                'customer_equipment_certificate',
                'second_inspection_photo',
                'second_inspection_video'
              )),
              uploaded_by INTEGER NOT NULL REFERENCES users(id),
              uploader_role TEXT NOT NULL,
              file_name TEXT NOT NULL,
              mime_type TEXT NOT NULL,
              file_size INTEGER NOT NULL,
              storage_path TEXT NOT NULL,
              caption TEXT NOT NULL DEFAULT '',
              uploaded_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS inspection_reports (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              inspection_id INTEGER NOT NULL UNIQUE REFERENCES inspections(id) ON DELETE CASCADE,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              officer_id TEXT NOT NULL REFERENCES officers(id),
              inspection_date TEXT NOT NULL,
              findings TEXT NOT NULL,
              equipment_condition TEXT NOT NULL,
              compliance_observations TEXT NOT NULL,
              violations_identified TEXT NOT NULL DEFAULT '',
              recommended_actions TEXT NOT NULL DEFAULT '',
              final_remarks TEXT NOT NULL,
              noc_validity_notes TEXT NOT NULL DEFAULT '',
              evidence_files_json TEXT NOT NULL DEFAULT '[]',
              submitted_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS inspection_findings (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              report_id INTEGER NOT NULL REFERENCES inspection_reports(id) ON DELETE CASCADE,
              checklist_item TEXT NOT NULL,
              status TEXT NOT NULL CHECK(status IN ('Pass', 'Fail', 'Needs Attention', 'N/A')),
              notes TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS noc_records (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              noc_number TEXT NOT NULL UNIQUE,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              application_id TEXT NOT NULL REFERENCES applications(id),
              establishment_id INTEGER NOT NULL REFERENCES establishments(id),
              issue_date TEXT NOT NULL,
              validity_months INTEGER NOT NULL,
              expiry_date TEXT NOT NULL,
              status TEXT NOT NULL CHECK(status IN ('Active', 'Expiring Soon', 'Expired', 'Superseded', 'Revoked')),
              issued_by INTEGER NOT NULL REFERENCES users(id),
              previous_noc_id INTEGER REFERENCES noc_records(id),
              created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS equipment (
              id TEXT PRIMARY KEY,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              establishment_id INTEGER NOT NULL REFERENCES establishments(id) ON DELETE CASCADE,
              name TEXT NOT NULL,
              category TEXT NOT NULL,
              quantity INTEGER NOT NULL CHECK(quantity > 0),
              installation_date TEXT NOT NULL,
              expiry_date TEXT NOT NULL,
              last_inspection_date TEXT,
              condition TEXT NOT NULL DEFAULT 'Good',
              status TEXT NOT NULL CHECK(status IN (
                'Active', 'Functional', 'Used', 'Damaged', 'Expired', 'Replacement Required', 'Replaced'
              )),
              replacement_date TEXT,
              document_note TEXT NOT NULL DEFAULT '',
              replaced_by_id TEXT,
              created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS equipment_history (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              equipment_id TEXT NOT NULL REFERENCES equipment(id) ON DELETE CASCADE,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              action TEXT NOT NULL,
              previous_status TEXT,
              new_status TEXT NOT NULL,
              notes TEXT NOT NULL DEFAULT '',
              attachment_name TEXT NOT NULL DEFAULT '',
              acted_by INTEGER NOT NULL REFERENCES users(id),
              created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS follow_ups (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              officer_id TEXT REFERENCES officers(id),
              previous_follow_up_date TEXT,
              due_date TEXT NOT NULL,
              status TEXT NOT NULL CHECK(status IN ('Scheduled', 'Pending', 'Overdue', 'Completed')),
              escalated INTEGER NOT NULL DEFAULT 0,
              created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS follow_up_reports (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              follow_up_id INTEGER NOT NULL UNIQUE REFERENCES follow_ups(id) ON DELETE CASCADE,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              officer_id TEXT NOT NULL REFERENCES officers(id),
              equipment_used INTEGER NOT NULL DEFAULT 0,
              equipment_functional INTEGER NOT NULL DEFAULT 1,
              equipment_expired INTEGER NOT NULL DEFAULT 0,
              replacement_required INTEGER NOT NULL DEFAULT 0,
              new_equipment_installed INTEGER NOT NULL DEFAULT 0,
              violations_exist INTEGER NOT NULL DEFAULT 0,
              observations TEXT NOT NULL,
              admin_reviewed INTEGER NOT NULL DEFAULT 0,
              admin_remarks TEXT NOT NULL DEFAULT '',
              submitted_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS violations (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              inspection_id INTEGER REFERENCES inspections(id),
              officer_id TEXT NOT NULL REFERENCES officers(id),
              category TEXT NOT NULL,
              description TEXT NOT NULL,
              evidence_notes TEXT NOT NULL DEFAULT '',
              required_action TEXT NOT NULL,
              deadline TEXT NOT NULL,
              status TEXT NOT NULL CHECK(status IN (
                'Open', 'Notice Issued', 'Correction Pending', 'Verification Pending', 'Resolved', 'Escalated'
              )),
              created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS corrective_actions (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              violation_id INTEGER NOT NULL REFERENCES violations(id) ON DELETE CASCADE,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              submission_notes TEXT NOT NULL,
              evidence_file_name TEXT NOT NULL DEFAULT '',
              evidence_storage_path TEXT NOT NULL DEFAULT '',
              submitted_at TEXT NOT NULL DEFAULT (datetime('now')),
              verified_by TEXT REFERENCES officers(id),
              verification_outcome TEXT NOT NULL DEFAULT '',
              verified_at TEXT
            );

            CREATE TABLE IF NOT EXISTS renewal_applications (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              application_id TEXT NOT NULL UNIQUE REFERENCES applications(id) ON DELETE CASCADE,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              previous_noc_id INTEGER NOT NULL REFERENCES noc_records(id),
              new_noc_id INTEGER REFERENCES noc_records(id),
              status TEXT NOT NULL CHECK(status IN (
                'Submitted',
                'Under Document Verification',
                'Document Corrections Required',
                'Documents Verified',
                'Physical Verification Pending',
                'Physical Appointment Booked',
                'First Inspection Report Submitted',
                'First Inspection Corrections Required',
                'Equipment Installation Pending',
                'Readiness & Training Verification Pending',
                'Second Inspection Pending',
                'Second Appointment Booked',
                'Second Inspection Unsuccessful',
                'Second Inspection Corrections Required',
                'Physical Inspection Completed',
                'Physical Inspection Unsuccessful',
                'Final Inspection Report Submitted',
                'Final Inspection Approved',
                'Final Inspection Rejected',
                'Pending Final Headquarters Approval',
                'NOC Approved',
                'NOC Issued',
                'NOC Issuance Rejected',
                'Under Review',
                'Inspection Scheduled',
                'Approved',
                'Rejected'
              )),
              created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS penalties (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              enforcement_case_id TEXT REFERENCES enforcement_cases(id),
              reason TEXT NOT NULL,
              amount REAL NOT NULL CHECK(amount >= 0),
              status TEXT NOT NULL CHECK(status IN ('Assessed', 'Paid', 'Waived', 'Disputed')),
              assessed_by INTEGER REFERENCES users(id),
              assessed_at TEXT NOT NULL DEFAULT (datetime('now')),
              due_date TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS enforcement_cases (
              id TEXT PRIMARY KEY,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              violation_id INTEGER REFERENCES violations(id),
              noc_id INTEGER REFERENCES noc_records(id),
              officer_id TEXT REFERENCES officers(id),
              violation_details TEXT NOT NULL,
              penalty_amount REAL NOT NULL DEFAULT 0,
              assignment_date TEXT,
              investigation_deadline TEXT NOT NULL,
              status TEXT NOT NULL CHECK(status IN (
                'Open', 'Under Investigation', 'Pending Supervisor Review', 'Legal Proceedings', 'Resolved', 'Closed'
              )),
              escalated INTEGER NOT NULL DEFAULT 0,
              supervisor_approved INTEGER NOT NULL DEFAULT 0,
              supervisor_remarks TEXT NOT NULL DEFAULT '',
              legal_action_type TEXT NOT NULL DEFAULT '',
              created_at TEXT NOT NULL DEFAULT (datetime('now')),
              closed_at TEXT
            );

            CREATE TABLE IF NOT EXISTS investigation_reports (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              case_id TEXT NOT NULL REFERENCES enforcement_cases(id) ON DELETE CASCADE,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              officer_id TEXT NOT NULL REFERENCES officers(id),
              visit_date TEXT NOT NULL,
              gps_coordinates TEXT NOT NULL DEFAULT '',
              communication_log TEXT NOT NULL DEFAULT '',
              notice_delivered INTEGER NOT NULL DEFAULT 0,
              findings TEXT NOT NULL,
              evidence_notes TEXT NOT NULL DEFAULT '',
              recommendation TEXT NOT NULL,
              submitted_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS payments (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              penalty_id INTEGER NOT NULL REFERENCES penalties(id) ON DELETE CASCADE,
              customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
              amount REAL NOT NULL,
              method TEXT NOT NULL,
              reference_number TEXT NOT NULL,
              status TEXT NOT NULL CHECK(status IN ('Pending', 'Completed')),
              recorded_by INTEGER NOT NULL REFERENCES users(id),
              paid_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS notifications (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
              customer_id TEXT REFERENCES customers(id) ON DELETE CASCADE,
              channel TEXT NOT NULL DEFAULT 'in_app' CHECK(channel IN ('in_app', 'email', 'sms')),
              title TEXT NOT NULL,
              message TEXT NOT NULL,
              category TEXT NOT NULL,
              is_read INTEGER NOT NULL DEFAULT 0,
              created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              actor_user_id INTEGER REFERENCES users(id),
              actor_role TEXT NOT NULL,
              action TEXT NOT NULL,
              entity_type TEXT NOT NULL,
              entity_id TEXT NOT NULL,
              customer_id TEXT,
              details TEXT NOT NULL DEFAULT '',
              created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS government_rules (
              key TEXT PRIMARY KEY,
              label TEXT NOT NULL,
              value_json TEXT NOT NULL,
              description TEXT NOT NULL,
              updated_by INTEGER REFERENCES users(id),
              updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS notification_templates (
              event_key TEXT PRIMARY KEY,
              label TEXT NOT NULL,
              subject_template TEXT NOT NULL,
              body_template TEXT NOT NULL,
              channel TEXT NOT NULL DEFAULT 'email' CHECK(channel IN ('in_app', 'email', 'sms')),
              updated_by INTEGER REFERENCES users(id),
              updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            """
        )
        conn.commit()
        _migrate_workflow_schema(conn)
        _seed_default_rules(conn)
        _seed_default_notification_templates(conn)
        conn.commit()
    finally:
        conn.close()

def _migrate_workflow_schema(conn: sqlite3.Connection) -> None:
    app_ddl_row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='applications'").fetchone()
    app_ddl = app_ddl_row['sql'] if app_ddl_row else ''
    app_cols = {r[1] for r in conn.execute('PRAGMA table_info(applications)').fetchall()}
    needs_app_mig = (
        'First Inspection Report Submitted' not in app_ddl
        or 'equipment_readiness_confirmed' not in app_cols
    )

    appt_cols = {r[1] for r in conn.execute('PRAGMA table_info(appointments)').fetchall()}
    needs_appt_mig = 'inspection_stage' not in appt_cols

    insp_ddl_row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='inspections'").fetchone()
    insp_ddl = insp_ddl_row['sql'] if insp_ddl_row else ''
    insp_cols = {r[1] for r in conn.execute('PRAGMA table_info(inspections)').fetchall()}
    needs_insp_mig = ('Successful' not in insp_ddl) or ('inspection_stage' not in insp_cols)

    ren_ddl_row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='renewal_applications'").fetchone()
    ren_ddl = ren_ddl_row['sql'] if ren_ddl_row else ''
    needs_ren_mig = 'First Inspection Report Submitted' not in ren_ddl

    if not (needs_app_mig or needs_appt_mig or needs_insp_mig or needs_ren_mig):
        return

    conn.commit()
    conn.execute('PRAGMA foreign_keys = OFF;')
    try:
        conn.execute('BEGIN')
        if needs_appt_mig:
            conn.execute('ALTER TABLE appointments ADD COLUMN inspection_stage INTEGER NOT NULL DEFAULT 1')

        if needs_app_mig:
            conn.execute('DROP TABLE IF EXISTS _tmp_applications_mig')
            conn.execute('CREATE TABLE _tmp_applications_mig AS SELECT * FROM applications')
            old_cols = {r[1] for r in conn.execute('PRAGMA table_info(_tmp_applications_mig)').fetchall()}
            conn.execute('DROP TABLE applications')
            conn.execute(
                """
                CREATE TABLE applications (
                  id TEXT PRIMARY KEY,
                  customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
                  establishment_id INTEGER NOT NULL REFERENCES establishments(id) ON DELETE CASCADE,
                  type TEXT NOT NULL CHECK(type IN ('new', 'renewal')),
                  status TEXT NOT NULL CHECK(status IN (
                    'Draft',
                    'Application Submitted',
                    'Under Document Verification',
                    'Document Corrections Required',
                    'Documents Verified',
                    'Physical Verification Pending',
                    'Physical Appointment Booked',
                    'First Inspection Report Submitted',
                    'First Inspection Corrections Required',
                    'Equipment Installation Pending',
                    'Readiness & Training Verification Pending',
                    'Second Inspection Pending',
                    'Second Appointment Booked',
                    'Second Inspection Unsuccessful',
                    'Second Inspection Corrections Required',
                    'Physical Inspection Completed',
                    'Physical Inspection Unsuccessful',
                    'Final Inspection Report Submitted',
                    'Final Inspection Approved',
                    'Final Inspection Rejected',
                    'Pending Final Headquarters Approval',
                    'NOC Approved',
                    'NOC Issued',
                    'NOC Issuance Rejected',
                    'Rejected'
                  )),
                  applicant_name TEXT NOT NULL,
                  contact_phone TEXT NOT NULL,
                  contact_email TEXT NOT NULL,
                  building_details_json TEXT NOT NULL DEFAULT '{}',
                  remarks TEXT NOT NULL DEFAULT '',
                  doc_verified_by INTEGER REFERENCES users(id),
                  doc_verified_at TEXT,
                  equipment_readiness_confirmed INTEGER NOT NULL DEFAULT 0,
                  equipment_readiness_at TEXT,
                  equipment_readiness_notes TEXT NOT NULL DEFAULT '',
                  equipment_readiness_verified INTEGER NOT NULL DEFAULT 0,
                  equipment_readiness_verified_by INTEGER REFERENCES users(id),
                  equipment_readiness_verified_at TEXT,
                  equipment_readiness_verifier_remarks TEXT NOT NULL DEFAULT '',
                  noc_initiated_by INTEGER REFERENCES users(id),
                  noc_initiated_at TEXT,
                  noc_initiation_remarks TEXT NOT NULL DEFAULT '',
                  hq_reviewed_by INTEGER REFERENCES users(id),
                  hq_reviewed_at TEXT,
                  hq_review_remarks TEXT NOT NULL DEFAULT '',
                  submitted_at TEXT,
                  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                )
                """
            )
            def _opt_col(name: str, default_sql: str) -> str:
                return name if name in old_cols else default_sql

            conn.execute(
                f"""
                INSERT INTO applications (
                  id, customer_id, establishment_id, type, status,
                  applicant_name, contact_phone, contact_email,
                  building_details_json, remarks,
                  doc_verified_by, doc_verified_at,
                  equipment_readiness_confirmed, equipment_readiness_at, equipment_readiness_notes,
                  equipment_readiness_verified, equipment_readiness_verified_by,
                  equipment_readiness_verified_at, equipment_readiness_verifier_remarks,
                  noc_initiated_by, noc_initiated_at, noc_initiation_remarks,
                  hq_reviewed_by, hq_reviewed_at, hq_review_remarks,
                  submitted_at, updated_at
                )
                SELECT
                  id, customer_id, establishment_id, type,
                  CASE status
                    WHEN 'Under Review' THEN 'Under Document Verification'
                    WHEN 'Verification Pending' THEN 'Under Document Verification'
                    WHEN 'Correction Required' THEN 'Document Corrections Required'
                    WHEN 'Inspection Scheduled' THEN 'Physical Appointment Booked'
                    WHEN 'Approved' THEN 'NOC Issued'
                    ELSE status
                  END,
                  applicant_name, contact_phone, contact_email,
                  building_details_json, remarks,
                  {_opt_col('doc_verified_by', 'NULL')}, {_opt_col('doc_verified_at', 'NULL')},
                  {_opt_col('equipment_readiness_confirmed', '0')}, {_opt_col('equipment_readiness_at', 'NULL')}, {_opt_col('equipment_readiness_notes', "''")},
                  {_opt_col('equipment_readiness_verified', '0')}, {_opt_col('equipment_readiness_verified_by', 'NULL')},
                  {_opt_col('equipment_readiness_verified_at', 'NULL')}, {_opt_col('equipment_readiness_verifier_remarks', "''")},
                  {_opt_col('noc_initiated_by', 'NULL')}, {_opt_col('noc_initiated_at', 'NULL')}, {_opt_col('noc_initiation_remarks', "''")},
                  {_opt_col('hq_reviewed_by', 'NULL')}, {_opt_col('hq_reviewed_at', 'NULL')}, {_opt_col('hq_review_remarks', "''")},
                  submitted_at, updated_at
                FROM _tmp_applications_mig
                """
            )
            conn.execute('DROP TABLE _tmp_applications_mig')

        if needs_insp_mig:
            conn.execute('DROP TABLE IF EXISTS _tmp_inspections_mig')
            conn.execute('CREATE TABLE _tmp_inspections_mig AS SELECT * FROM inspections')
            old_insp_cols = {r[1] for r in conn.execute('PRAGMA table_info(_tmp_inspections_mig)').fetchall()}
            stage_sel = 'inspection_stage' if 'inspection_stage' in old_insp_cols else '1'
            conn.execute('DROP TABLE inspections')
            conn.execute(
                """
                CREATE TABLE inspections (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
                  application_id TEXT REFERENCES applications(id),
                  appointment_id INTEGER REFERENCES appointments(id),
                  officer_id TEXT NOT NULL REFERENCES officers(id),
                  inspection_stage INTEGER NOT NULL DEFAULT 1,
                  scheduled_date TEXT NOT NULL,
                  status TEXT NOT NULL DEFAULT 'Scheduled' CHECK(status IN ('Scheduled', 'Completed', 'Failed', 'Successful', 'Unsuccessful')),
                  created_at TEXT NOT NULL DEFAULT (datetime('now'))
                )
                """
            )
            conn.execute(
                f"""
                INSERT INTO inspections (id, customer_id, application_id, appointment_id, officer_id, inspection_stage, scheduled_date, status, created_at)
                SELECT id, customer_id, application_id, appointment_id, officer_id, {stage_sel}, scheduled_date,
                  CASE status
                    WHEN 'Completed' THEN 'Successful'
                    WHEN 'Failed' THEN 'Unsuccessful'
                    ELSE status
                  END,
                  created_at
                FROM _tmp_inspections_mig
                """
            )
            conn.execute('DROP TABLE _tmp_inspections_mig')

        if needs_ren_mig:
            conn.execute('DROP TABLE IF EXISTS _tmp_renewals_mig')
            conn.execute('CREATE TABLE _tmp_renewals_mig AS SELECT * FROM renewal_applications')
            conn.execute('DROP TABLE renewal_applications')
            conn.execute(
                """
                CREATE TABLE renewal_applications (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  application_id TEXT NOT NULL UNIQUE REFERENCES applications(id) ON DELETE CASCADE,
                  customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
                  previous_noc_id INTEGER NOT NULL REFERENCES noc_records(id),
                  new_noc_id INTEGER REFERENCES noc_records(id),
                  status TEXT NOT NULL CHECK(status IN (
                    'Submitted',
                    'Under Document Verification',
                    'Document Corrections Required',
                    'Documents Verified',
                    'Physical Verification Pending',
                    'Physical Appointment Booked',
                    'First Inspection Report Submitted',
                    'First Inspection Corrections Required',
                    'Equipment Installation Pending',
                    'Readiness & Training Verification Pending',
                    'Second Inspection Pending',
                    'Second Appointment Booked',
                    'Second Inspection Unsuccessful',
                    'Second Inspection Corrections Required',
                    'Physical Inspection Completed',
                    'Physical Inspection Unsuccessful',
                    'Final Inspection Report Submitted',
                    'Final Inspection Approved',
                    'Final Inspection Rejected',
                    'Pending Final Headquarters Approval',
                    'NOC Approved',
                    'NOC Issued',
                    'NOC Issuance Rejected',
                    'Under Review',
                    'Inspection Scheduled',
                    'Approved',
                    'Rejected'
                  )),
                  created_at TEXT NOT NULL DEFAULT (datetime('now'))
                )
                """
            )
            conn.execute(
                """
                INSERT INTO renewal_applications (id, application_id, customer_id, previous_noc_id, new_noc_id, status, created_at)
                SELECT id, application_id, customer_id, previous_noc_id, new_noc_id,
                  CASE status
                    WHEN 'Under Review' THEN 'Under Document Verification'
                    WHEN 'Inspection Scheduled' THEN 'Physical Appointment Booked'
                    WHEN 'Approved' THEN 'NOC Issued'
                    ELSE status
                  END,
                  created_at
                FROM _tmp_renewals_mig
                """
            )
            conn.execute('DROP TABLE _tmp_renewals_mig')

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.execute('PRAGMA foreign_keys = ON;')

def _seed_default_notification_templates(conn: sqlite3.Connection) -> None:
    templates = [
        (
            'application_submitted',
            '1. Application Submitted',
            'Fire NOC Application Submitted ({application_id})',
            'Your Fire NOC application {application_id} for {establishment_name} has been submitted for Headquarters document verification.',
            'email',
        ),
        (
            'documents_verified',
            '2. Documents Verified by Headquarters',
            'Documents Verified — Physical Verification Unlocked ({application_id})',
            'Headquarters has verified all uploaded compliance documents for application {application_id} ({establishment_name}). You may now book your Physical Verification appointment in the Customer Portal.',
            'email',
        ),
        (
            'document_correction_requested',
            '3. Document Correction Requested',
            'Document Corrections Required ({application_id})',
            'Headquarters requested corrections for application {application_id} ({establishment_name}). Affected document(s): {document_names}. Remarks: {remarks}',
            'email',
        ),
        (
            'corrected_documents_resubmitted',
            '4. Corrected Documents Resubmitted',
            'Corrected Documents Resubmitted ({application_id})',
            'Your corrected compliance document(s) for application {application_id} ({establishment_name}) have been resubmitted for Headquarters verification.',
            'email',
        ),
        (
            'physical_appointment_confirmed',
            '5. Physical Appointment Booking Confirmed',
            'Physical Verification Appointment Confirmed ({application_id})',
            'Your Physical Verification appointment for application {application_id} ({establishment_name}) is confirmed for {slot_date} at {slot_time}.',
            'email',
        ),
        (
            'physical_inspection_completed',
            '6. Physical Inspection Completed (Successful)',
            'Physical Inspection Completed Successfully ({application_id})',
            'Physical inspection for application {application_id} ({establishment_name}) has been marked Successful. Remarks: {remarks}',
            'email',
        ),
        (
            'physical_inspection_unsuccessful',
            '7. Physical Inspection Unsuccessful',
            'Physical Inspection Marked Unsuccessful ({application_id})',
            'Physical inspection for application {application_id} ({establishment_name}) was marked Unsuccessful. Observations/Remarks: {remarks}',
            'email',
        ),
        (
            'noc_submitted_for_final_approval',
            '8. Submitted for Final NOC Approval',
            'Application Submitted for Final Headquarters NOC Approval ({application_id})',
            'Application {application_id} ({establishment_name}) has cleared document and physical verification and is now Pending Final Headquarters Approval.',
            'email',
        ),
        (
            'final_noc_approved',
            '9. Final NOC Approval Granted & Issued',
            'Fire NOC Approved & Issued: {noc_number}',
            'Congratulations! Final Headquarters approval has been granted for application {application_id} ({establishment_name}). Official Fire NOC {noc_number} is issued (valid {issue_date} to {expiry_date}) and ready for download. Next mandatory follow-up: {next_follow_up_date}.',
            'email',
        ),
        (
            'noc_issuance_rejected',
            '10. NOC Issuance Rejected',
            'NOC Issuance Request Rejected ({application_id})',
            'Headquarters has rejected NOC issuance for application {application_id} ({establishment_name}). Remarks: {remarks}',
            'email',
        ),
        (
            'first_inspection_submitted',
            '11. First Inspection Report Submitted to HQ',
            'First Physical Inspection Report Submitted ({application_id})',
            'Inspecting officer submitted the Stage 1 Initial Site Assessment & Equipment Recommendations for application {application_id} ({establishment_name}) for Headquarters review.',
            'in_app',
        ),
        (
            'first_inspection_approved',
            '12. First Inspection Report Approved by HQ',
            'First Inspection Approved — Equipment Setup Unlocked ({application_id})',
            'Headquarters approved the First Physical Inspection Report for application {application_id} ({establishment_name}). View approved fire safety equipment requirements & complete Fire Safety Training in Fire Safety Equipment Compliance. Instructions: {remarks}',
            'email',
        ),
        (
            'first_inspection_rejected',
            '13. First Inspection Report Returned / Rejected',
            'First Inspection Report Corrections Required ({application_id})',
            'Headquarters returned or rejected the First Physical Inspection Report for application {application_id} ({establishment_name}). Remarks: {remarks}',
            'email',
        ),
        (
            'customer_equipment_readiness_submitted',
            '14. Customer Equipment Readiness Declared',
            'Customer Equipment Readiness Declared ({application_id})',
            'Customer declared all required fire safety equipment installed for {application_id} ({establishment_name}). Verification of equipment readiness & training is pending.',
            'in_app',
        ),
        (
            'training_verified',
            '15. Fire Safety Training & Readiness Verified',
            'Training & Readiness Verified — 2nd Inspection Unlocked ({application_id})',
            'Fire safety training & compliance requirements for application {application_id} ({establishment_name}) have been verified. {remarks}',
            'email',
        ),
        (
            'training_rejected',
            '16. Fire Safety Training Corrections Required',
            'Fire Safety Training Verification Rejected ({application_id})',
            'Fire safety training submission for application {application_id} ({establishment_name}) requires corrections before verification. Remarks: {remarks}',
            'email',
        ),
        (
            'second_appointment_confirmed',
            '17. Second Inspection (Practical Trial) Appointment Confirmed',
            'Second Physical Inspection Confirmed ({application_id})',
            'Your Second Physical Inspection (Practical Fire Safety Trial) appointment for application {application_id} ({establishment_name}) is confirmed for {slot_date} at {slot_time}.',
            'email',
        ),
        (
            'final_inspection_submitted',
            '18. Final Inspection Report & Trial Video Submitted',
            'Final Inspection & Trial Video Submitted to HQ ({application_id})',
            'Officer submitted the Stage 2 Practical Trial Report & mandatory video evidence for application {application_id} ({establishment_name}) for Headquarters approval.',
            'in_app',
        ),
        (
            'final_inspection_approved',
            '19. Final Inspection Report Approved by HQ',
            'Final Physical Inspection Approved ({application_id})',
            'Headquarters approved the Final Physical Inspection Report & Practical Trial for application {application_id} ({establishment_name}). Application is now eligible for NOC issuance processing. Remarks: {remarks}',
            'email',
        ),
        (
            'final_inspection_rejected',
            '20. Final Inspection Report Returned / Rejected',
            'Final Inspection Verification Action Required ({application_id})',
            'Headquarters rejected or requested additional evidence for the Final Inspection Report of application {application_id} ({establishment_name}). Remarks: {remarks}',
            'email',
        ),
    ]
    for key, label, subj, body, channel in templates:
        conn.execute(
            """
            INSERT OR IGNORE INTO notification_templates (event_key, label, subject_template, body_template, channel)
            VALUES (?, ?, ?, ?, ?)
            """,
            (key, label, subj, body, channel),
        )


def _seed_default_rules(conn: sqlite3.Connection) -> None:
    rules = [
        (
            'required_document_categories',
            'Required NOC Application Documents',
            ['Building Floor Plan', 'Fire Safety Equipment Layout', 'Structural Stability Certificate', 'Occupancy Permit', 'Electrical Safety Certificate'],
            'Document categories required for new and renewal Fire NOC applications.',
        ),
        (
            'inspection_checklist_items',
            'Physical Inspection Checklist',
            ['Fire extinguishers', 'Fire alarms', 'Sprinkler systems', 'Emergency exits', 'Emergency staircases', 'Fire hydrants', 'Emergency lighting'],
            'Mandatory inspection checklist items verified during on-site physical inspection.',
        ),
        (
            'noc_validity_months',
            'Default NOC Validity Period (Months)',
            12,
            'Prescribed validity duration in months when a new or renewed NOC is issued.',
        ),
        (
            'follow_up_interval_months',
            'Mandatory Follow-Up Interval (Months)',
            6,
            'Interval in months for periodic post-NOC safety follow-up inspections.',
        ),
        (
            'renewal_reminder_days',
            'NOC Renewal Reminder Thresholds (Days)',
            [30, 15, 7],
            'Days before NOC expiry when mandatory customer reminders are generated.',
        ),
        (
            'violation_correction_days',
            'Corrective Action Deadline (Days)',
            15,
            'Default deadline in days allocated to resolve an identified safety violation.',
        ),
        (
            'expired_noc_grace_days',
            'Expired NOC Grace Period (Days)',
            7,
            'Configured grace period after NOC expiry before penalty and enforcement escalation.',
        ),
        (
            'expired_noc_penalty_amount',
            'Prescribed Expired NOC Penalty Amount',
            5000,
            'Configurable administrative penalty unit assessed for operating with an expired NOC past grace period.',
        ),
        (
            'investigation_deadline_days',
            'Enforcement Investigation Deadline (Days)',
            14,
            'Mandatory deadline in days for an assigned investigating officer to submit findings.',
        ),
        (
            'training_required',
            'Mandatory Fire Safety Training Required',
            True,
            'Whether at least one designated representative must complete verified fire safety training before the Second Physical Inspection.',
        ),
        (
            'training_min_percentage',
            'Minimum Fire Safety Training Score (%)',
            75,
            'Minimum prescribed fire safety training percentage score required for verification.',
        ),
        (
            'training_min_personnel',
            'Minimum Trained Designated Personnel',
            1,
            'Minimum number of verified trained designated persons required per application.',
        ),
        (
            'training_certificate_required',
            'Require Training Certificate / Supporting Evidence',
            True,
            'Whether uploading a training certificate or supporting proof is mandatory for training verification.',
        ),
        (
            'second_inspection_video_required',
            'Require Video Evidence for Second Physical Trial',
            True,
            'Whether mandatory video proof of the practical fire safety trial must be uploaded before submitting the Final Inspection Report.',
        ),
    ]
    for key, label, val, desc in rules:
        conn.execute(
            'INSERT OR IGNORE INTO government_rules (key, label, value_json, description) VALUES (?, ?, ?, ?)',
            (key, label, json.dumps(val), desc),
        )


def get_rule(conn: sqlite3.Connection, key: str, fallback: Any) -> Any:
    row = conn.execute('SELECT value_json FROM government_rules WHERE key = ?', (key,)).fetchone()
    if not row:
        return fallback
    try:
        return json.loads(row['value_json'])
    except Exception:
        return fallback


def generate_customer_id(conn: sqlite3.Connection) -> str:
    rows = conn.execute("SELECT id FROM customers WHERE id LIKE 'FNOC-%'").fetchall()
    max_num = 10000
    for r in rows:
        try:
            n = int(r['id'].replace('FNOC-', ''))
            if n > max_num:
                max_num = n
        except ValueError:
            continue
    return f'FNOC-{max_num + 1}'


def generate_application_id(conn: sqlite3.Connection) -> str:
    year = datetime.now(timezone.utc).year
    rows = conn.execute('SELECT id FROM applications').fetchall()
    max_num = 0
    for r in rows:
        parts = r['id'].split('-')
        try:
            n = int(parts[-1])
            if n > max_num:
                max_num = n
        except ValueError:
            continue
    return f'APP-{year}-{max_num + 1:04d}'


def generate_noc_number(conn: sqlite3.Connection) -> str:
    year = datetime.now(timezone.utc).year
    rows = conn.execute('SELECT noc_number FROM noc_records').fetchall()
    max_num = 0
    for r in rows:
        parts = r['noc_number'].split('-')
        try:
            n = int(parts[-1])
            if n > max_num:
                max_num = n
        except ValueError:
            continue
    return f'NOC-{year}-{max_num + 1:04d}'


def generate_enforcement_case_id(conn: sqlite3.Connection) -> str:
    year = datetime.now(timezone.utc).year
    rows = conn.execute('SELECT id FROM enforcement_cases').fetchall()
    max_num = 0
    for r in rows:
        parts = r['id'].split('-')
        try:
            n = int(parts[-1])
            if n > max_num:
                max_num = n
        except ValueError:
            continue
    return f'ENF-{year}-{max_num + 1:03d}'


def compute_compliance_score(conn: sqlite3.Connection, customer_id: str) -> dict[str, Any]:
    latest_noc = conn.execute(
        'SELECT * FROM noc_records WHERE customer_id = ? ORDER BY id DESC LIMIT 1',
        (customer_id,),
    ).fetchone()

    equipment_rows = conn.execute(
        "SELECT * FROM equipment WHERE customer_id = ? AND status != 'Replaced'",
        (customer_id,),
    ).fetchall()

    latest_report = conn.execute(
        'SELECT * FROM inspection_reports WHERE customer_id = ? ORDER BY id DESC LIMIT 1',
        (customer_id,),
    ).fetchone()

    findings = (
        conn.execute('SELECT * FROM inspection_findings WHERE report_id = ?', (latest_report['id'],)).fetchall()
        if latest_report
        else []
    )

    open_violations = conn.execute(
        "SELECT * FROM violations WHERE customer_id = ? AND status != 'Resolved'",
        (customer_id,),
    ).fetchall()

    latest_follow_up = conn.execute(
        'SELECT * FROM follow_ups WHERE customer_id = ? ORDER BY id DESC LIMIT 1',
        (customer_id,),
    ).fetchone()
            