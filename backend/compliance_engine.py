from datetime import datetime
from backend.auth import create_notification, log_audit, notify_all_admins
from backend.db import db_transaction, generate_enforcement_case_id, get_rule, iso_date_offset, utc_now_sql


def _days_between(from_iso: str, to_iso: str) -> int:
    return (datetime.strptime(to_iso[:10], '%Y-%m-%d').date() - datetime.strptime(from_iso[:10], '%Y-%m-%d').date()).days


def run_compliance_sweep(actor_user_id: int | None = None) -> dict[str, int]:
    today = iso_date_offset(0)
    summary = {'renewalRemindersSent': 0, 'expiredNocsProcessed': 0, 'overdueFollowUpsEscalated': 0, 'expiringEquipmentAlerts': 0, 'overdueInvestigationsEscalated': 0}

    with db_transaction() as conn:
        thresholds = get_rule(conn, 'renewal_reminder_days', [30, 15, 7])
        grace_days = int(get_rule(conn, 'expired_noc_grace_days', 7))
        penalty_amt = float(get_rule(conn, 'expired_noc_penalty_amount', 5000))
        inv_days = int(get_rule(conn, 'investigation_deadline_days', 14))
        max_thresh = max([int(x) for x in thresholds] + [30]) if thresholds else 30

        now_sql = utc_now_sql()
        for noc in conn.execute("SELECT n.*, c.user_id as customer_user_id, c.full_name FROM noc_records n JOIN customers c ON c.id=n.customer_id WHERE n.status IN ('Active','Expiring Soon')").fetchall():
            exp_at = noc['expires_at'] if 'expires_at' in noc.keys() else ''
            if exp_at and now_sql >= exp_at:
                conn.execute("UPDATE noc_records SET status='Expired' WHERE id=?", (noc['id'],))
                summary['expiredNocsProcessed'] += 1
                continue
            days_left = _days_between(today, noc['expiry_date'])
            if 0 <= days_left <= max_thresh and noc['status'] == 'Active':
                conn.execute("UPDATE noc_records SET status='Expiring Soon' WHERE id=?", (noc['id'],))
            for th in thresholds:
                th_i = int(th)
                title = f'NOC Renewal Reminder ({th_i}-Day Window)'
                if 0 <= days_left <= th_i and not conn.execute('SELECT 1 FROM notifications WHERE user_id=? AND title=? AND message LIKE ? LIMIT 1', (noc['customer_user_id'], title, f"%{noc['noc_number']}%")).fetchone():
                    create_notification(conn, noc['customer_user_id'], noc['customer_id'], title, f"Your Fire NOC {noc['noc_number']} expires on {noc['expiry_date']} ({days_left} day(s) remaining). Please submit a renewal application.", 'renewal', 'email')
                    summary['renewalRemindersSent'] += 1
            if days_left < 0:
                conn.execute("UPDATE noc_records SET status='Expired' WHERE id=?", (noc['id'],))
                days_exp = abs(days_left)
                if days_exp > grace_days and not conn.execute('SELECT id FROM enforcement_cases WHERE noc_id=? LIMIT 1', (noc['id'],)).fetchone():
                    case_id = generate_enforcement_case_id(conn)
                    conn.execute("INSERT INTO enforcement_cases (id, customer_id, noc_id, violation_details, penalty_amount, investigation_deadline, status) VALUES (?, ?, ?, ?, ?, ?, 'Open')",
                                 (case_id, noc['customer_id'], noc['id'], f"NOC {noc['noc_number']} expired on {noc['expiry_date']} ({days_exp} days past expiry, exceeding {grace_days}-day grace period) without renewal.", penalty_amt, iso_date_offset(inv_days)))
                    conn.execute("INSERT INTO penalties (customer_id, enforcement_case_id, reason, amount, status, assessed_by, due_date) VALUES (?, ?, ?, ?, 'Assessed', ?, ?)",
                                 (noc['customer_id'], case_id, f"Operating with expired Fire NOC ({noc['noc_number']}) past configured grace period", penalty_amt, actor_user_id, iso_date_offset(14)))
                    create_notification(conn, noc['customer_user_id'], noc['customer_id'], 'NOC Expired & Enforcement Notice', f"Fire NOC {noc['noc_number']} has expired past the grace period. Enforcement Case {case_id} opened with penalty {penalty_amt}.", 'enforcement', 'email')
                    notify_all_admins(conn, noc['customer_id'], 'Non-Compliance Detected: Expired NOC', f"Customer {noc['customer_id']} ({noc['full_name']}) NOC {noc['noc_number']} expired. Enforcement Case {case_id} created.", 'enforcement')
                    log_audit(conn, actor_user_id, 'system', 'EXPIRED_NOC_ENFORCEMENT_OPENED', 'enforcement_case', case_id, noc['customer_id'], f"Auto-detected expired NOC {noc['noc_number']}")
                    summary['expiredNocsProcessed'] += 1

        for fu in conn.execute("SELECT f.*, c.user_id as customer_user_id, o.user_id as officer_user_id FROM follow_ups f JOIN customers c ON c.id=f.customer_id LEFT JOIN officers o ON o.id=f.officer_id WHERE f.status IN ('Scheduled','Pending')").fetchall():
            d_due = _days_between(today, fu['due_date'])
            if d_due <= 7 and fu['status'] == 'Scheduled':
                conn.execute("UPDATE follow_ups SET status='Pending' WHERE id=?", (fu['id'],))
                if fu['officer_user_id']:
                    create_notification(conn, fu['officer_user_id'], fu['customer_id'], 'Six-Month Follow-Up Due', f"Mandatory six-month follow-up for {fu['customer_id']} is due on {fu['due_date']}.", 'follow_up', 'in_app')
            if d_due < 0 and fu['escalated'] == 0:
                conn.execute("UPDATE follow_ups SET status='Overdue', escalated=1 WHERE id=?", (fu['id'],))
                notify_all_admins(conn, fu['customer_id'], 'Overdue Six-Month Follow-Up Escalated', f"Follow-up #{fu['id']} for customer {fu['customer_id']} was due {fu['due_date']} and has been escalated.", 'follow_up')
                if fu['officer_user_id']:
                    create_notification(conn, fu['officer_user_id'], fu['customer_id'], 'Overdue Follow-Up Reminder', f"Follow-up #{fu['id']} for customer {fu['customer_id']} is OVERDUE (due {fu['due_date']}). Submit report immediately.", 'follow_up', 'sms')
                log_audit(conn, actor_user_id, 'system', 'FOLLOW_UP_ESCALATED', 'follow_up', str(fu['id']), fu['customer_id'], f"Follow-up overdue since {fu['due_date']}")
                summary['overdueFollowUpsEscalated'] += 1

        for eq in conn.execute("SELECT e.*, c.user_id as customer_user_id FROM equipment e JOIN customers c ON c.id=e.customer_id WHERE e.status IN ('Active','Functional')").fetchall():
            d_left = _days_between(today, eq['expiry_date'])
            if d_left < 0:
                conn.execute("UPDATE equipment SET status='Expired', condition='Expired' WHERE id=?", (eq['id'],))
                create_notification(conn, eq['customer_user_id'], eq['customer_id'], 'Fire Equipment Expired', f"Equipment {eq['name']} ({eq['id']}) expired on {eq['expiry_date']}. Replacement is required.", 'equipment', 'email')
                summary['expiringEquipmentAlerts'] += 1
            elif d_left <= 30:
                title = 'Equipment Expiry Approaching'
                if not conn.execute('SELECT 1 FROM notifications WHERE user_id=? AND title=? AND message LIKE ? LIMIT 1', (eq['customer_user_id'], title, f"%{eq['id']}%")).fetchone():
                    create_notification(conn, eq['customer_user_id'], eq['customer_id'], title, f"Equipment {eq['name']} ({eq['id']}) expires on {eq['expiry_date']} ({d_left} days left).", 'equipment', 'in_app')
                    summary['expiringEquipmentAlerts'] += 1

        for ec in conn.execute("SELECT id, customer_id, investigation_deadline FROM enforcement_cases WHERE status IN ('Open','Under Investigation') AND escalated=0").fetchall():
            if _days_between(today, ec['investigation_deadline']) < 0:
                conn.execute('UPDATE enforcement_cases SET escalated=1 WHERE id=?', (ec['id'],))
                notify_all_admins(conn, ec['customer_id'], 'Overdue Investigation Deadline Escalated', f"Enforcement Case {ec['id']} passed compliance deadline {ec['investigation_deadline']}.", 'enforcement')
                summary['overdueInvestigationsEscalated'] += 1

    return summary
