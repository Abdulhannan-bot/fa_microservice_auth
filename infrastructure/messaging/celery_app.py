from __future__ import annotations

from celery import Celery

from core.config import get_settings

settings = get_settings()

_broker = settings.BROKER
_rabbit = settings.RABBITMQ
_redis = settings.REDIS

broker_url = (_broker.CELERY_BROKER_URL if _broker else None) or (_rabbit.URL if _rabbit else None)
if not broker_url:
    raise RuntimeError(
        "Celery broker is not configured: set BROKER__CELERY_BROKER_URL or RABBITMQ__URL"
    )

result_backend = (
    (_broker.CELERY_RESULT_BACKEND if _broker else None)
    or (_redis.URL if _redis else None)
)

celery = Celery(
    "auth_service",
    broker=broker_url,
    backend=result_backend,
    include=["infrastructure.messaging.tasks"],
)

celery.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_default_queue="auth",
    task_acks_late=True,  # redeliver if a worker dies mid-task (make tasks idempotent)
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    task_soft_time_limit=45,
    task_time_limit=60,
    task_ignore_result=True,  # fire-and-forget (emails); opt in per task if needed
    result_expires=3600,
    broker_connection_retry_on_startup=True,
    task_publish_retry=True,
    task_publish_retry_policy={
        "max_retry": 2,
        "interval_start": 0.0,
        "interval_step": 0.2,
        "interval_max": 0.5
    }
)