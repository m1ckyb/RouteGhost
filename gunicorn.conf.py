"""Gunicorn configuration for RouteGhost."""

bind = "0.0.0.0:5001"
workers = 1
threads = 4
worker_class = "gthread"
timeout = 120
graceful_timeout = 30
keepalive = 5


def worker_exit(server, worker):
    """Gracefully stop background threads and MQTT when a worker exits."""
    try:
        import main as app_main
        app_main.request_shutdown()
    except Exception:
        pass
    try:
        from mqtt_handler import mqtt_manager
        mqtt_manager.stop()
    except Exception:
        pass
