"""gunicorn settings for the detector service: gunicorn --config python:detector_service.gunicorn_conf "detector_service:create_app()".

Setting names as documented for the pinned gunicorn 26.2.0 (gunicorn/config.py).
"""

import json
import logging
import os

bind = "0.0.0.0:8080"  # reachable only on the compose network `backend`, which has no route out
# Sync workers: one request per process. A slow input (the quadratic patterns, README "Known limitations before
# production") stalls one process, and gunicorn kills a worker stuck longer than `timeout`; the API's read timeout
# (11 s) is longer, so the kill, not the client, ends the work and nothing is left running.
worker_class = "sync"
workers = int(os.environ.get("DETECTOR_WORKERS", "4"))
timeout = 10
worker_tmp_dir = "/tmp"  # worker heartbeat files; the root filesystem is read-only
control_socket_disable = True  # no gunicornc control socket (nothing uses it; the disk is read-only)
accesslog = None  # the service writes its own JSON line per request


class JsonFormatter(logging.Formatter):
    """gunicorn's own log lines (start, workers, signals, errors) as JSON, like the service's lines."""

    def format(self, record: logging.LogRecord) -> str:
        line = {"event": "gunicorn", "level": record.levelname.lower(), "message": record.getMessage()}
        if record.exc_info and record.exc_info[0]:
            line["error"] = record.exc_info[0].__name__  # the class only
        return json.dumps(line)


logconfig_dict = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"json": {"()": "detector_service.gunicorn_conf.JsonFormatter"}},
    "handlers": {"stdout": {"class": "logging.StreamHandler", "formatter": "json", "stream": "ext://sys.stdout"}},
    "loggers": {"gunicorn.error": {"level": "INFO", "handlers": ["stdout"], "propagate": False}},
    "root": {"level": "WARNING", "handlers": ["stdout"]},
}
