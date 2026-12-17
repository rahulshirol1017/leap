from datetime import datetime
from backend.auth import create_notification, log_audit, notify_all_admins
from backend.db import db_transaction, generate_enforcement_case_id, get_rule, iso_date_offset

def _days_between(from_iso: str, to_iso: str) -> int:
    a = datetime.strptime(from_iso, '%Y-%m-%d').date()
    b = datetime.strptime(to_iso, '%Y-%m-%d').date()
    return (b - a).days

def run_compliance_sweep(actor_user_id: int | None = None) -> dict[str, int]:
    today = iso_date_offset(0)
    summary = {
        'renewalRemindersSent': 0,
        'expiredNocsProcessed': 0,
        'overdueFollowUpsEscalated': 0,
        'expiringEquipmentAlerts': 0,
        'overdueInvestigationsEscalated': 0,
    }
    
    with db_transaction() as conn:
        reminder_thresholds = get_rule(conn, 'renewal_reminder_days', [30, 15, 7])
        grace_days = int(get_rule(conn, 'expired_noc_grace_days', 7))
        penalty_amount = float(get_rule(conn, 'expired_noc_penalty_amount', 5000))
        investigation_days = int(get_rule(conn, 'investigation_deadline_days', 14))

        
        nocs = conn.execute(
            """
            SELECT n.*, c.user_id as customer_user_id, c.full_name
            FROM noc_records n
            JOIN customers c ON c.id = n.customer_id
            WHERE n.status IN ('Active', 'Expiring Soon')
            """
        ).fetchall()

        max_threshold=max([int(x) for x in reminder_thresholds] + [30]) if reminder_thresholds else 30 
        for noc in nocs:
            days_left=_days_between(today , noc["expiry_date"])
            

            if 0 <= days_left <= max_threshold and noc['status'] == 'Active':
                conn.execute("UPDATE noc_records SET status = 'Expiring Soon' WHERE id = ?", (noc['id'],))
            
            for threshold in reminder_thresholds:
                threshold_int=int(threshold)
                if 0 <= days_left <= threshold_int:
                    title = f'NOC Renewal Reminder ({threshold_int}-Day Window)'
                    exists = conn.execute(
                        'SELECT 1 FROM notifications WHERE user_id = ? AND title = ? AND message LIKE ? LIMIT 1',
                        (noc['customer_user_id'], title, f"%{noc['noc_number']}%"),
                    ).fetchone()

                    if not exists:
                        create_notification(
                            conn, 
                            noc["customer_user_id"],
                            noc["customer_id"],
                            title,
                            f"Your Fire NOC {noc['noc_number']} expires on {noc['expiry_date']} ({days_left} day(s) remaining). Please submit a renewal application."
                            'renewal',
                            'email',
                        )
                        summary['renewalRemindersSent']+=1
            if days_left < 0:
                conn.execute("UPDATE noc_records SET status = 'Expired' WHERE id = ?", (noc['id'],))
                days_expired = abs(days_left)
                existing_case = conn.execute(
                    'SELECT id FROM enforcement_cases WHERE noc_id = ? LIMIT 1',
                    (noc['id'],),
                ).fetchone()

                if not existing_case and days_expired > grace_days:
                    case_id = generate_enforcement_case_id(conn)
                    deadline = iso_date_offset(investigation_days)

                    conn.execute(
                        """
                        INSERT INTO enforcement_cases (id, customer_id, noc_id, violation_details, penalty_amount, investigation_deadline, status)
                        VALUES (?, ?, ?, ?, ?, ?, 'Open')
                        """,
                        (
                            case_id,
                            noc['customer_id'],
                            noc['id'],
                            f"NOC {noc['noc_number']} expired on {noc['expiry_date']} ({days_expired} days past expiry, exceeding {grace_days}-day grace period) without renewal.",
                            penalty_amount,
                            deadline,
                        ),
                    )

                    conn.execute(
                        """
                        INSERT INTO penalties (customer_id, enforcement_case_id, reason, amount, status, assessed_by, due_date)
                        VALUES (?, ?, ?, ?, 'Assessed', ?, ?)
                        """,
                        (
                            noc['customer_id'],
                            case_id,
                            f"Operating with expired Fire NOC ({noc['noc_number']}) past configured grace period",
                            penalty_amount,
                            actor_user_id,
                            iso_date_offset(14),
                        ),
                    )

                    create_notification(
                        conn,
                        noc['customer_user_id'],
                        noc['customer_id'],
                        'NOC Expired & Enforcement Notice',
                        f"Fire NOC {noc['noc_number']} has expired past the grace period. Enforcement Case {case_id} opened with penalty {penalty_amount}.",
                        'enforcement',
                        'email',
                    )
                    notify_all_admins(
                        conn,
                        noc['customer_id'],
                        'Non-Compliance Detected: Expired NOC',
                        f"Customer {noc['customer_id']} ({noc['full_name']}) NOC {noc['noc_number']} expired. Enforcement Case {case_id} created.",
                        'enforcement',
                    )
                    log_audit(
                        conn,
                        actor_user_id,
                        'system',
                        'EXPIRED_NOC_ENFORCEMENT_OPENED',
                        'enforcement_case',
                        case_id,
                        noc['customer_id'],
                        f"Auto-detected expired NOC {noc['noc_number']}",
                    )
                    summary["expiredNocsProcessed"]+=1


        follow_ups = conn.execute(
            """
            SELECT f.*, c.user_id as customer_user_id, o.user_id as officer_user_id
            FROM follow_ups f
            JOIN customers c ON c.id = f.customer_id
            LEFT JOIN officers o ON o.id = f.officer_id
            WHERE f.status IN ('Scheduled', 'Pending')
            """
        ).fetchall()
