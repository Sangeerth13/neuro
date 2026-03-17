import cv2
import time
import requests
import numpy as np
from datetime import datetime
import pandas as pd # Added for saving training data

# --- Configuration ---
FLASK_API_URL = "http://127.0.0.1:5000/api/ingest_spikes"
# Adjust this threshold: higher value means less sensitive to small movements
# Note: Motion is measured as sum of pixel intensity differences.
MOTION_THRESHOLD = 500
# How often to send data (in seconds). Lower value means faster updates.
SEND_INTERVAL_SEC = 1

# --- Setup for Model Training Data Collection (Optional) ---
# Set to True to save data for training your ML model
# When collecting training data, try to keep movement to a minimum (e.g., just background)
COLLECT_TRAINING_DATA = False # <--- Set to TRUE when collecting data, then FALSE for demo
TRAINING_DATA_FILE = "webcam_normal_data.csv"
training_data_log = []
MAX_TRAINING_SAMPLES = 600 # Collect 10 minutes (600 seconds) of normal data

def process_frame_for_spikes(current_frame_gray, prev_frame_gray):
    """
    Simulates 'spike' generation based on motion between frames.
    Higher 'spike_rate' indicates more motion.
    """
    if prev_frame_gray is None:
        return 0 # No motion detected for the very first frame

    # Calculate absolute difference between current and previous frame
    frame_diff = cv2.absdiff(current_frame_gray, prev_frame_gray)

    # Threshold the difference to highlight significant changes
    # Pixels with intensity difference > 25 become white (255), others black (0)
    _, thresh = cv2.threshold(frame_diff, 25, 255, cv2.THRESH_BINARY) # Adjust 25 for sensitivity

    # Count the number of white pixels (pixels that changed significantly)
    # This directly correlates to the amount of "motion" or "events"
    motion_pixels = np.sum(thresh == 255)

    return motion_pixels # This is our simulated "spike_rate"

def send_spike_rate_to_flask(spike_rate):
    """Sends the calculated spike rate to the Flask backend."""
    payload = {
        "timestamp": datetime.now().isoformat(),
        "spike_rate": int(spike_rate) # Ensure it's an integer
    }

    try:
        response = requests.post(FLASK_API_URL, json=payload)
        response.raise_for_status() # Raises HTTPError for bad responses (4xx or 5xx)
        print(f"[{datetime.now().strftime('%H:%M:%S')}] Sent spike_rate: {spike_rate}. Backend response: {response.json().get('detection_result', {}).get('message', 'N/A')}")

    except requests.exceptions.RequestException as e:
        print(f"[{datetime.now().strftime('%H:%M:%S')}] Failed to send data: {e}")

def collect_and_send_webcam_data():
    """Captures webcam feed, converts to spike rates, and sends to Flask."""

    cap = cv2.VideoCapture(0) # 0 for default webcam
    if not cap.isOpened():
        print("Error: Could not open webcam.")
        return

    print(f"Webcam opened successfully. Sending data to {FLASK_API_URL}")
    print(f"COLLECT_TRAINING_DATA is set to: {COLLECT_TRAINING_DATA}")
    if COLLECT_TRAINING_DATA:
        print(f"Collecting {MAX_TRAINING_SAMPLES} samples for training data into {TRAINING_DATA_FILE}...")

    prev_frame_gray = None
    last_send_time = time.time()

    try:
        while True:
            ret, frame = cap.read()
            if not ret:
                print("Failed to grab frame.")
                break

            # Convert frame to grayscale for simpler processing
            current_frame_gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)

            # Apply a blur to reduce noise, making motion detection smoother
            current_frame_gray = cv2.GaussianBlur(current_frame_gray, (21, 21), 0)

            # Calculate spike rate based on motion
            spike_rate = process_frame_for_spikes(current_frame_gray, prev_frame_gray)

            # Display the processed frame (optional, for visualization)
            cv2.imshow('Webcam Motion (Grayscale, Blurred)', current_frame_gray)

            # Update previous frame for next iteration
            prev_frame_gray = current_frame_gray

            # --- Send data to Flask Backend ---
            if time.time() - last_send_time >= SEND_INTERVAL_SEC:
                send_spike_rate_to_flask(spike_rate)
                last_send_time = time.time()

                # --- Collect training data if enabled ---
                if COLLECT_TRAINING_DATA:
                    training_data_log.append({
                        "timestamp": datetime.now().isoformat(),
                        "spike_rate": int(spike_rate),
                        "label": "normal" # Assume normal during collection phase
                    })
                    if len(training_data_log) >= MAX_TRAINING_SAMPLES:
                        print(f"Finished collecting {MAX_TRAINING_SAMPLES} training samples.")
                        break # Exit loop after collecting enough data

            # Press 'q' to quit the video feed and script
            if cv2.waitKey(1) & 0xFF == ord('q'):
                print("Exiting webcam feed.")
                break

    finally:
        cap.release()
        cv2.destroyAllWindows()

        # Save collected training data if enabled
        if COLLECT_TRAINING_DATA and training_data_log:
            df_training = pd.DataFrame(training_data_log)
            # Save the training data in the 'edge/' folder or where specified
            df_training.to_csv(TRAINING_DATA_FILE, index=False)
            print(f"Training data saved to {TRAINING_DATA_FILE}")

if __name__ == '__main__':
    collect_and_send_webcam_data()