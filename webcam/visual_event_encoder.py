from datetime import datetime
import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))
from dashboard.log_manager import write_webcam_log


def encode_and_log(frame_number, motion_score, intrusion_flag,
                   snapshot_path, contour_count, motion_area, ids_queue=None):
    """
    Packages webcam event into IDS-readable signal dict.
    Logs to database and pushes to IDS queue if provided.
    """
    signal = {
        "source": "webcam",
        "timestamp": datetime.now().isoformat(),
        "frame_number": frame_number,
        "motion_score": motion_score,
        "intrusion_flag": intrusion_flag,
        "snapshot_path": snapshot_path or "",
        "contour_count": contour_count,
        "motion_area": motion_area
    }

    # Write to database
    write_webcam_log(
        frame_number=frame_number,
        motion_score=motion_score,
        intrusion_flag=intrusion_flag,
        snapshot_path=snapshot_path or "",
        contour_count=contour_count,
        motion_area=motion_area
    )

    # Push to IDS queue if connected
    if ids_queue is not None:
        try:
            ids_queue.put_nowait(signal)
        except Exception:
            pass  # queue full — drop gracefully

    return signal
