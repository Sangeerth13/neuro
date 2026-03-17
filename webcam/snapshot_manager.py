import cv2
import os
from datetime import datetime


SNAPSHOTS_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), '..', 'snapshots'
)


def save_snapshot(frame, contours, intrusion_flag):
    """
    Annotates and saves frame as JPG snapshot.
    Returns: saved file path or None
    """
    try:
        os.makedirs(SNAPSHOTS_DIR, exist_ok=True)

        annotated = frame.copy()

        # Draw contour bounding boxes in green
        for contour in contours:
            x, y, w, h = cv2.boundingRect(contour)
            cv2.rectangle(annotated, (x, y), (x + w, y + h),
                          (0, 255, 0), 2)

        # Add intrusion warning text if zone breached
        if intrusion_flag:
            cv2.putText(annotated, "INTRUSION DETECTED",
                        (10, 30), cv2.FONT_HERSHEY_SIMPLEX,
                        1.0, (0, 0, 255), 2)

        # Add timestamp overlay
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cv2.putText(annotated, ts, (10, frame.shape[0] - 10),
                    cv2.FONT_HERSHEY_SIMPLEX, 0.5, (255, 255, 255), 1)

        # Save file
        filename = datetime.now().strftime("snapshot_%Y%m%d_%H%M%S.jpg")
        filepath = os.path.join(SNAPSHOTS_DIR, filename)
        cv2.imwrite(filepath, annotated)

        return filepath

    except Exception as e:
        print(f"[SNAPSHOT ERROR] {e}")
        return None
