import cv2

# Defines a smaller, more focused intrusion zone
# Covers only the central-lower portion of the frame
# Adjust these coordinates to match your specific camera setup
INTRUSION_ZONES = [
    {"name": "zone_center", "coords": (160, 160, 480, 360)},
]


def check_intrusion(contours, frame_shape):
    """
    Checks if any motion contour overlaps with defined intrusion zones.
    Returns: intrusion_flag (bool), zone_name (str or None)
    """
    for zone in INTRUSION_ZONES:
        x1, y1, x2, y2 = zone["coords"]
        for contour in contours:
            cx, cy, cw, ch = cv2.boundingRect(contour)
            if (cx < x2 and cx + cw > x1 and
                    cy < y2 and cy + ch > y1):
                return True, zone["name"]
    return False, None


def draw_zones(frame):
    """Draws intrusion zone boundaries on frame in red."""
    for zone in INTRUSION_ZONES:
        x1, y1, x2, y2 = zone["coords"]
        cv2.rectangle(frame, (x1, y1), (x2, y2), (0, 0, 255), 2)
        cv2.putText(frame, zone["name"], (x1 + 5, y1 + 20),
                    cv2.FONT_HERSHEY_SIMPLEX, 0.5, (0, 0, 255), 1)
    return frame
