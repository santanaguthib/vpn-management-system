from apscheduler.schedulers.background import BackgroundScheduler

from modules.database import cleanup_old_logs
from modules.report_generator import (
    save_scheduled_daily_csv,
    save_scheduled_monthly_csv,
    save_scheduled_weekly_csv,
)
from modules.security_analyzer import check_expired_certificates, detect_suspicious_activity
from modules.vpn_monitor import monitor_connections

scheduler = BackgroundScheduler()


def start_scheduler() -> None:
    if scheduler.running:
        return
    scheduler.add_job(monitor_connections, "interval", seconds=15, id="vpn_monitor", replace_existing=True)
    scheduler.add_job(
        detect_suspicious_activity, "interval", minutes=5, id="security_check", replace_existing=True
    )
    scheduler.add_job(save_scheduled_daily_csv, "cron", hour=0, minute=5, id="daily_report", replace_existing=True)
    scheduler.add_job(
        save_scheduled_weekly_csv, "cron", day_of_week="mon", hour=0, minute=10, id="weekly_report", replace_existing=True
    )
    scheduler.add_job(
        save_scheduled_monthly_csv, "cron", day=1, hour=0, minute=15, id="monthly_report", replace_existing=True
    )
    scheduler.add_job(cleanup_old_logs, "cron", hour=2, minute=0, id="cleanup_logs", replace_existing=True)
    scheduler.add_job(
        check_expired_certificates, "interval", hours=1, id="cert_check", replace_existing=True
    )
    scheduler.start()


def stop_scheduler() -> None:
    if scheduler.running:
        scheduler.shutdown(wait=False)
