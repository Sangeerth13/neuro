import cv2
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ids.readiness import readiness
import threading
import time
import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from webcam.motion_detector import MotionDetector
from webcam.intrusion_zone import check_intrusion, draw_zones
from webcam.snapshot_manager import save_snapshot
from webcam.visual_event_encoder import encode_and_log

# Thresholds
MOTION_THRESHOLD = 45.0       # motion score above this gets logged
INTRUSION_THRESHOLD = 10.0    # lower threshold for intrusion zones
FRAME_INTERVAL = 0.03         # ~30 fps
WARMUP_FRAMES = 30            # frames to skip while MOG2 learns background


class WebcamCapture:
    def __init__(self, ids_queue=None):
        self.ids_queue = ids_queue
        self.stop_event = threading.Event()
        self.thread = threading.Thread(
            target=self._capture_loop, daemon=True
        )
        self.frame_number = 0
        self.detector = MotionDetector()

    def start(self):
        self.thread.start()
        print("[WEBCAM] Capture started.")

    def stop(self):
        self.stop_event.set()
        self.thread.join(timeout=3)
        print("[WEBCAM] Capture stopped.")

    def _capture_loop(self):
        cap = cv2.VideoCapture(0)
        if not cap.isOpened():
            print("[WEBCAM ERROR] Cannot open camera. "
                  "Check System Settings > Privacy > Camera.")
            return

        cap.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
        cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
        print(f"[WEBCAM] Camera opened. "
              f"Learning background for {WARMUP_FRAMES} frames...")

        while not self.stop_event.is_set():
            ret, frame = cap.read()
            if not ret:
                print("[WEBCAM WARNING] Failed to read frame.")
                time.sleep(0.5)
                continue

            self.frame_number += 1

            # Run motion detection every frame to train MOG2
            motion_score, contours, motion_area = \
                self.detector.detect(frame)

            # Skip processing during warmup — let MOG2 learn background
            if self.frame_number <= WARMUP_FRAMES:
                if self.frame_number == WARMUP_FRAMES:
                    print("[WEBCAM] Background learned. Monitoring active.")
                readiness.mark_ready("webcam")
                time.sleep(FRAME_INTERVAL)
                continue

            # Check intrusion zones
            intrusion_flag, zone_name = check_intrusion(
                contours, frame.shape
            )

            # Only log and process if motion is significant
            if motion_score > MOTION_THRESHOLD or intrusion_flag:
                snapshot_path = None

                # Save snapshot on intrusion or high motion
                if intrusion_flag or motion_score > 50:
                    annotated = draw_zones(frame.copy())
                    snapshot_path = save_snapshot(
                        annotated, contours, intrusion_flag
                    )

                # Encode and send to IDS
                encode_and_log(
                    frame_number=self.frame_number,
                    motion_score=motion_score,
                    intrusion_flag=intrusion_flag,
                    snapshot_path=snapshot_path,
                    contour_count=len(contours),
                    motion_area=motion_area,
                    ids_queue=self.ids_queue
                )

                status = "INTRUSION" if intrusion_flag else "MOTION"
                print(f"[WEBCAM] {status} | Frame: {self.frame_number} "
                      f"| Score: {motion_score} "
                      f"| Contours: {len(contours)}")

            time.sleep(FRAME_INTERVAL)

        cap.release()
        print("[WEBCAM] Camera released.")


# ── Standalone test ──────────────────────────────────────
if __name__ == "__main__":
    print("[WEBCAM] Running standalone test — press Ctrl+C to stop.")
    webcam = WebcamCapture(ids_queue=None)
    webcam.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[WEBCAM] Stopping...")
        webcam.stop()
        print("[WEBCAM] Test complete.")
