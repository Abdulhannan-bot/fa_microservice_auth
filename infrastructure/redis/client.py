import redis

from core.config import get_settings

settings = get_settings()

_redis_url = (
    settings.REDIS.URL
    if settings.REDIS and settings.REDIS.URL
    else "redis://localhost:6379/0"
)

redis_client = redis.Redis.from_url(
    _redis_url,
    decode_responses=True,
    socket_connect_timeout=5,
    socket_timeout=5,
    retry_on_timeout=True,
    health_check_interval=30,
)