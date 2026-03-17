import schedule
import time
import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))
from database.db_config import get_connection


def cleanup_old_logs():
    print("[CLEANUP] Running nightly log cleanup...")
    conn = get_connection()
    try:
        # spike_logs — keep 2 weeks
        conn.execute("""
            DELETE FROM spike_logs
            WHERE timestamp < datetime('now', '-14 days')
        """)

        # anomaly_logs — keep 3 weeks
        conn.execute("""
            DELETE FROM anomaly_logs
            WHERE timestamp < datetime('now', '-21 days')
        """)

        # threat_logs — keep forever, never deleted
        # webcam_logs — keep 2 weeks
        conn.execute("""
            DELETE FROM webcam_logs
            WHERE timestamp < datetime('now', '-14 days')
        """)

        # iot_logs — keep 3 weeks
        conn.execute("""
            DELETE FROM iot_logs
            WHERE timestamp < datetime('now', '-21 days')
        """)

        # system_health_logs — keep 4 weeks
        conn.execute("""
            DELETE FROM system_health_logs
            WHERE timestamp < datetime('now', '-28 days')
        """)

        conn.commit()
        print("[CLEANUP] Log cleanup completed successfully.")

    except Exception as e:
        print(f"[CLEANUP ERROR] {e}")
    finally:
        conn.close()


def start_scheduler():
    """Schedules cleanup to run every day at midnight."""
    schedule.every().day.at("00:00").do(cleanup_old_logs)
    print("[CLEANUP] Scheduler started — cleanup runs daily at midnight.")
    while True:
        schedule.run_pending()
        time.sleep(60)


if __name__ == "__main__":
    # Run cleanup immediately when called directly (for testing)
    cleanup_old_logs()
