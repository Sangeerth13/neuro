"""
NeuroShield TLS Configuration
================================
Central module for all TLS settings.
Imported by iot_listener, virtual_sensors, keyboard_demo, and app.py.

TLS modes:
  DISABLED  — plain text (development, no certs needed)
  OPTIONAL  — try TLS, fall back to plain if certs missing
  ENFORCED  — TLS required, refuse plain connections
"""

import os
import ssl

# ── Project paths ──────────────────────────────────────────
BASE_DIR  = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CERT_DIR  = os.path.join(BASE_DIR, "security", "tls")

CA_CERT     = os.path.join(CERT_DIR, "ca.crt")
CLIENT_CERT = os.path.join(CERT_DIR, "client.crt")
CLIENT_KEY  = os.path.join(CERT_DIR, "client.key")
SERVER_CERT = os.path.join(CERT_DIR, "server.crt")
SERVER_KEY  = os.path.join(CERT_DIR, "server.key")

# ── TLS mode ───────────────────────────────────────────────
# Change to "ENFORCED" in production
TLS_MODE = "OPTIONAL"   # DISABLED | OPTIONAL | ENFORCED

# ── MQTT settings ──────────────────────────────────────────
MQTT_BROKER       = "localhost"
MQTT_PORT_PLAIN   = 1883    # plain text
MQTT_PORT_TLS     = 8883    # TLS encrypted
MQTT_KEEPALIVE    = 60

# ── Flask / Dashboard settings ─────────────────────────────
FLASK_HOST        = "0.0.0.0"
FLASK_PORT_PLAIN  = 5001    # HTTP
FLASK_PORT_TLS    = 5443    # HTTPS


def certs_exist():
    """Check if all required certificate files are present."""
    return all(os.path.exists(p) for p in [CA_CERT, CLIENT_CERT, CLIENT_KEY])


def server_certs_exist():
    """Check if server certificate files are present."""
    return all(os.path.exists(p) for p in [CA_CERT, SERVER_CERT, SERVER_KEY])


def tls_enabled():
    """Return True if TLS should be used based on mode + cert availability."""
    if TLS_MODE == "DISABLED":
        return False
    if TLS_MODE == "ENFORCED":
        if not certs_exist():
            raise FileNotFoundError(
                f"[TLS] ENFORCED mode but certificates missing in {CERT_DIR}\n"
                f"Run: bash security/tls/generate_certs.sh"
            )
        return True
    # OPTIONAL — use TLS only if certs exist
    return certs_exist()


def get_mqtt_config():
    """
    Returns (broker, port, use_tls) tuple.
    Call this wherever MQTT connections are made.
    """
    if tls_enabled():
        return MQTT_BROKER, MQTT_PORT_TLS, True
    return MQTT_BROKER, MQTT_PORT_PLAIN, False


def apply_mqtt_tls(client):
    """
    Apply TLS settings to a paho MQTT client.
    Call before client.connect().

    Usage:
        from security.tls_config import apply_mqtt_tls, get_mqtt_config
        broker, port, use_tls = get_mqtt_config()
        if use_tls:
            apply_mqtt_tls(client)
        client.connect(broker, port, 60)
    """
    client.tls_set(
        ca_certs    = CA_CERT,
        certfile    = CLIENT_CERT,
        keyfile     = CLIENT_KEY,
        tls_version = ssl.PROTOCOL_TLS_CLIENT,
    )
    # Allow self-signed certificates (required for local dev)
    client.tls_insecure_set(True)


def get_flask_ssl_context():
    """
    Returns SSL context for Flask/SocketIO or None if TLS disabled.

    Usage:
        from security.tls_config import get_flask_ssl_context
        ssl_ctx = get_flask_ssl_context()
        socketio.run(app, ssl_context=ssl_ctx, ...)
    """
    if not server_certs_exist():
        return None
    if TLS_MODE == "DISABLED":
        return None

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(SERVER_CERT, SERVER_KEY)
    ctx.load_verify_locations(CA_CERT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return (SERVER_CERT, SERVER_KEY)


def get_status():
    """Return TLS status dict for dashboard display."""
    return {
        "mode":          TLS_MODE,
        "tls_enabled":   tls_enabled() if TLS_MODE != "ENFORCED" else certs_exist(),
        "certs_present": certs_exist(),
        "server_certs":  server_certs_exist(),
        "mqtt_port":     MQTT_PORT_TLS if tls_enabled() else MQTT_PORT_PLAIN,
        "flask_port":    FLASK_PORT_TLS if server_certs_exist() else FLASK_PORT_PLAIN,
        "cert_dir":      CERT_DIR,
    }


def print_status():
    s = get_status()
    print(f"[TLS] Mode        : {s['mode']}")
    print(f"[TLS] TLS Active  : {s['tls_enabled']}")
    print(f"[TLS] Certs Found : {s['certs_present']}")
    print(f"[TLS] MQTT Port   : {s['mqtt_port']}")
    print(f"[TLS] Flask Port  : {s['flask_port']}")


if __name__ == "__main__":
    print_status()
