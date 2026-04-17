from app.engine.scan_orchestrator import run_scan_pipeline


def run_scan_task(scan_id: int, target_url: str, progress_callback=None):
    return run_scan_pipeline(scan_id=scan_id, target_url=target_url, progress_callback=progress_callback)
