import cv2
import numpy as np


class MotionDetector:
    def __init__(self, min_contour_area=2000):
        # MOG2 background subtractor
        self.bg_subtractor = cv2.createBackgroundSubtractorMOG2(
            history=500,
            varThreshold=50,
            detectShadows=False
        )
        self.min_contour_area = min_contour_area

    def detect(self, frame):
        """
        Analyzes a frame for motion.
        Returns: motion_score (0-100), contours, total_motion_area
        """
        # Blur to reduce noise
        blurred = cv2.GaussianBlur(frame, (21, 21), 0)

        # Generate foreground mask
        fg_mask = self.bg_subtractor.apply(blurred)

        # Threshold to clean up mask
        _, thresh = cv2.threshold(fg_mask, 25, 255, cv2.THRESH_BINARY)

        # Dilate to fill gaps
        dilated = cv2.dilate(thresh, None, iterations=2)

        # Find contours
        contours, _ = cv2.findContours(
            dilated, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE
        )

        # Filter small contours
        valid_contours = [
            c for c in contours
            if cv2.contourArea(c) > self.min_contour_area
        ]

        # Calculate total motion area
        total_area = sum(cv2.contourArea(c) for c in valid_contours)

        # Calculate motion score (0-100) relative to frame size
        frame_area = frame.shape[0] * frame.shape[1]
        if len(valid_contours) < 2:
            return 0.0, [], 0.0
        motion_score = min(100.0, (total_area / frame_area) * 500)

        return round(motion_score, 2), valid_contours, round(total_area, 2)
