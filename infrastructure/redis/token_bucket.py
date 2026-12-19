import logging
import math

import redis

from infrastructure.redis.client import redis_client

logger = logging.getLogger(__name__)

_TOKEN_BUCKET = redis_client.register_script(
    """
    local t = redis.call("TIME")
    local now = tonumber(t[1]) + tonumber(t[2])/1000000
    local capacity, refill_rate = tonumber(ARGV[1]), tonumber(ARGV[2])
    local requested, ttl = tonumber(ARGV[3]), tonumber(ARGV[4])

    local data = redis.call("HMGET", KEYS[1], "tokens", "last_refill")
    local tokens, last_refill = tonumber(data[1]), tonumber(data[2])
    if tokens == nil then
        tokens, last_refill = capacity, now
    end

    tokens = math.min(capacity, tokens + math.max(0, now - last_refill) * refill_rate)

    local allowed = 0
    if tokens >= requested then
        tokens = tokens - requested
        allowed = 1
    end

    redis.call("HSET", KEYS[1], "tokens", tokens, "last_refill", now)
    redis.call("EXPIRE", KEYS[1], ttl)
    return {allowed, tostring(tokens)}
    """
)


def consume_token_bucket(
    key: str,
    capacity: int,
    refill_per_second: float,
    requested: int = 1,
    fail_open: bool = True,
) -> tuple[bool, float]:
    ttl = math.ceil(capacity / refill_per_second) * 2
    try:
        allowed, tokens = _TOKEN_BUCKET(
            keys=[key], args=[capacity, refill_per_second, requested, ttl]
        )
        return allowed == 1, float(tokens)
    except redis.RedisError:
        logger.exception("Token bucket Redis error")
        return (True, 0.0) if fail_open else (False, 0.0)
