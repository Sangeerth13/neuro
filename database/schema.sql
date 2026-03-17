CREATE TABLE IF NOT EXISTS spike_logs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp           DATETIME DEFAULT CURRENT_TIMESTAMP,
    neuron_id           INTEGER,
    spike_rate          REAL,
    inter_spike_interval REAL,
    spike_amplitude     REAL,
    firing_pattern      TEXT,
    network_layer       INTEGER,
    is_simulated        INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS anomaly_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp       DATETIME DEFAULT CURRENT_TIMESTAMP,
    source_layer    TEXT,
    observed_value  REAL,
    baseline_value  REAL,
    z_score         REAL,
    iqr_breach      INTEGER,
    severity        TEXT,
    passed_to_ml    INTEGER
);

CREATE TABLE IF NOT EXISTS threat_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp       DATETIME DEFAULT CURRENT_TIMESTAMP,
    alert_id        TEXT UNIQUE,
    source_layer    TEXT,
    attack_type     TEXT,
    severity        TEXT,
    anomaly_score   REAL,
    confidence      REAL,
    model_used      TEXT,
    affected_node   TEXT,
    duration_ms     INTEGER,
    response_taken  TEXT,
    is_false_positive INTEGER DEFAULT 0,
    analyst_notes   TEXT
);

CREATE TABLE IF NOT EXISTS webcam_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp       DATETIME DEFAULT CURRENT_TIMESTAMP,
    frame_number    INTEGER,
    motion_score    REAL,
    intrusion_flag  INTEGER,
    snapshot_path   TEXT,
    contour_count   INTEGER,
    motion_area     REAL
);

CREATE TABLE IF NOT EXISTS iot_logs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp           DATETIME DEFAULT CURRENT_TIMESTAMP,
    device_id           TEXT,
    protocol            TEXT,
    mqtt_topic          TEXT,
    payload             TEXT,
    payload_size        INTEGER,
    message_frequency   REAL,
    anomaly_flag        INTEGER,
    attack_type         TEXT,
    connection_status   TEXT
);

CREATE TABLE IF NOT EXISTS system_health_logs (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp               DATETIME DEFAULT CURRENT_TIMESTAMP,
    cpu_usage               REAL,
    memory_usage            REAL,
    inference_time_ms       REAL,
    false_positive_count    INTEGER,
    ids_uptime_seconds      INTEGER,
    baseline_last_updated   DATETIME,
    error_message           TEXT
);
