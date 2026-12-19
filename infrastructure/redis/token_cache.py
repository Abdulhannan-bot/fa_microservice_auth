import hashlib
import json
import logging
import math
import random
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import redis

from core.config import get_settings
from core.constants import (
    CACHE_AVALANCHE_JITTER_SECONDS,
    CACHE_MISS,
    LOCK_WAIT_INITIAL_SLEEP,
    LOCK_WAIT_MAX_SLEEP,
    LOCK_WAIT_TOTAL_SECONDS,
    NEGATIVE_CACHE_TTL,
    TOKEN_BLACKLIST_PREFIX,
    TOKEN_CACHE_PREFIX,
    TOKEN_CACHE_TTL,
    TOKEN_LOCK_PREFIX,
    TOKEN_LOCK_TTL,
    USER_REVOKED_AFTER_PREFIX,
)

settings = get_settings()
logger = logging.getLogger(__name__)


@dataclass
class CacheResult:
    hit: bool  # key existed (positive or negative)
    valid: bool  # positive entry
    data: dict[str, Any] | None = None
    error: bool = False  # Redis itself failed -> caller should bypass the cache


_redis_url = settings.REDIS.URL if settings.REDIS and settings.REDIS.URL else "redis://localhost:6379/0"

redis_client = redis.Redis.from_url(
    _redis_url,
    decode_responses=True,
    socket_connect_timeout=5,
    socket_timeout=5,
    retry_on_timeout=True,
    health_check_interval=30,
)


# ---------------------------------------------------------------- keys
def get_token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:32]


def get_cache_key(token: str) -> str:
    return f"{TOKEN_CACHE_PREFIX}{get_token_hash(token)}"


def get_lock_key(token: str) -> str:
    return f"{TOKEN_LOCK_PREFIX}{get_token_hash(token)}"


# ------------------------------------------------- AVALANCHE: TTL jitter
def get_cache_ttl_with_jitter(base_ttl: int, jitter_seconds: int = CACHE_AVALANCHE_JITTER_SECONDS) -> int:
    """Add a small random TTL extension so entries don't all expire at the same instant."""
    if base_ttl <= 0:
        return base_ttl
    return base_ttl + random.randint(0, max(1, jitter_seconds))


# ------------------------------------------------------- cache read/write
def cache_token_data(
    token: str,
    user_data: dict[str, Any],
    ttl: int = TOKEN_CACHE_TTL,
    hard_cap: int | None = None,
) -> bool:
    """
    Positive-cache a token. `hard_cap` (the JWT's remaining lifetime) is applied
    AFTER jitter so a cache entry can never outlive the token itself.
    """
    effective_ttl = get_cache_ttl_with_jitter(ttl)
    if hard_cap is not None:
        effective_ttl = min(effective_ttl, hard_cap)
    if effective_ttl <= 0:  # SETEX rejects 0/negative TTL
        return False
    try:
        redis_client.setex(get_cache_key(token), effective_ttl, json.dumps(user_data))
        return True
    except redis.RedisError:
        logger.exception("Failed to cache token")
        return False


# ----------------------------------------- PENETRATION: negative caching
def cache_invalid_token(token: str, ttl: int = NEGATIVE_CACHE_TTL) -> bool:
    """Negative-cache an invalid token so repeated bad requests don't hit the DB."""
    try:
        redis_client.setex(get_cache_key(token), get_cache_ttl_with_jitter(ttl), CACHE_MISS)
        return True
    except redis.RedisError:
        logger.exception("Failed to negative-cache token")
        return False


def get_cached_token_data(token: str) -> CacheResult:
    """
    miss          -> CacheResult(hit=False, valid=False)
    negative hit  -> CacheResult(hit=True,  valid=False)
    positive hit  -> CacheResult(hit=True,  valid=True, data=...)
    Redis failure -> CacheResult(error=True)
    """
    try:
        cached = redis_client.get(get_cache_key(token))
        if cached is None:
            return CacheResult(hit=False, valid=False)
        if cached == CACHE_MISS:
            return CacheResult(hit=True, valid=False)
        return CacheResult(hit=True, valid=True, data=json.loads(cached))
    except Exception:
        logger.exception("Failed to read token cache")
        return CacheResult(hit=False, valid=False, error=True)


# ------------------------------------------------- STAMPEDE: mutex lock
def acquire_token_lock(token: str, ttl: int = TOKEN_LOCK_TTL) -> str | None:
    """Returns a lock token if acquired, None if someone else owns it (or Redis failed)."""
    lock_key = get_lock_key(token)
    lock_token = str(uuid.uuid4())
    try:
        if redis_client.set(lock_key, lock_token, nx=True, ex=ttl):
            return lock_token
        return None
    except redis.RedisError:
        logger.exception("Failed to acquire token lock")
        return None


# GET + DEL must be atomic, otherwise a worker whose lock expired could delete
# the lock now owned by another worker.
_RELEASE_LOCK = redis_client.register_script(
    """
    if redis.call("get", KEYS[1]) == ARGV[1] then
        return redis.call("del", KEYS[1])
    end
    return 0
    """
)


def release_token_lock(token: str, lock_token: str) -> bool:
    try:
        return _RELEASE_LOCK(keys=[get_lock_key(token)], args=[lock_token]) == 1
    except redis.RedisError:
        logger.exception("Failed to release token lock")
        return False


# --------------------------- ties all three protections together
def fetch_token_data(
    token: str,
    loader: Callable[[str], dict[str, Any] | None],
    max_ttl: int | None = None,
) -> dict[str, Any] | None:
    """
    Cache-aside read with stampede / penetration / avalanche protection.

    loader(token) -> dict for a valid user, None otherwise. Exceptions (e.g. DB down)
                     propagate and are NEVER negative-cached.
    max_ttl       -> JWT remaining lifetime; caps the positive-cache TTL.
    """
    ttl = TOKEN_CACHE_TTL if max_ttl is None else min(TOKEN_CACHE_TTL, max_ttl)

    def _from(result: CacheResult) -> dict[str, Any] | None:
        return result.data if result.valid else None

    def _load_and_cache() -> dict[str, Any] | None:
        data = loader(token)
        if data is None:
            cache_invalid_token(token)
        else:
            cache_token_data(token, data, ttl=ttl, hard_cap=max_ttl)
        return data

    # 1) fast path
    result = get_cached_token_data(token)
    if result.error:
        return loader(token)
    if result.hit:
        return _from(result)

    # 2) miss -> try to become the single loader
    lock_token = acquire_token_lock(token)
    if lock_token:
        try:
            result = get_cached_token_data(token)  # double-check
            if result.hit:
                return _from(result)
            return _load_and_cache()
        finally:
            release_token_lock(token, lock_token)

    # 3) someone else is loading -> poll with exponential backoff + jitter
    deadline = time.monotonic() + LOCK_WAIT_TOTAL_SECONDS
    sleep_for = LOCK_WAIT_INITIAL_SLEEP
    while time.monotonic() < deadline:
        time.sleep(sleep_for * random.uniform(0.5, 1.0))
        result = get_cached_token_data(token)
        if result.error:
            return loader(token)
        if result.hit:
            return _from(result)
        sleep_for = min(sleep_for * 2, LOCK_WAIT_MAX_SLEEP)

    # 4) lock holder was slow or crashed -> direct load
    logger.warning("Lock wait timed out for %s, loading directly", get_token_hash(token))
    return loader(token)


# ------------------------------------------------ RATE LIMITING (Lua, atomic)
# _TOKEN_BUCKET = redis_client.register_script(
#     """
#     local t = redis.call("TIME")
#     local now = tonumber(t[1]) + tonumber(t[2])/1000000
#     local capacity, refill_rate = tonumber(ARGV[1]), tonumber(ARGV[2])
#     local requested, ttl = tonumber(ARGV[3]), tonumber(ARGV[4])

#     local data = redis.call("HMGET", KEYS[1], "tokens", "last_refill")
#     local tokens, last_refill = tonumber(data[1]), tonumber(data[2])
#     if tokens == nil then
#         tokens, last_refill = capacity, now
#     end

#     tokens = math.min(capacity, tokens + math.max(0, now - last_refill) * refill_rate)

#     local allowed = 0
#     if tokens >= requested then
#         tokens = tokens - requested
#         allowed = 1
#     end

#     redis.call("HSET", KEYS[1], "tokens", tokens, "last_refill", now)
#     redis.call("EXPIRE", KEYS[1], ttl)
#     return {allowed, tostring(tokens)}
#     """
# )


# def consume_token_bucket(
#     key: str,
#     capacity: int,
#     refill_per_second: float,
#     requested: int = 1,
#     fail_open: bool = True,
# ) -> tuple[bool, float]:
#     ttl = math.ceil(capacity / refill_per_second) * 2
#     try:
#         allowed, tokens = _TOKEN_BUCKET(
#             keys=[key], args=[capacity, refill_per_second, requested, ttl]
#         )
#         return allowed == 1, float(tokens)
#     except redis.RedisError:
#         logger.exception("Token bucket Redis error")
#         return (True, 0.0) if fail_open else (False, 0.0)


# # ------------------------------------------------------------ revocation
# def revoke_token(jti: str, ttl_seconds: int, token: str | None = None) -> bool:
#     """
#     Denylist a token for the rest of its natural life and drop its cache entry.
#     The denylist entry is the source of truth; the cache DEL is hygiene.
#     """
#     if ttl_seconds <= 0:
#         return True
#     try:
#         pipe = redis_client.pipeline(transaction=True)
#         pipe.setex(f"{TOKEN_BLACKLIST_PREFIX}{jti}", ttl_seconds, "1")
#         if token:
#             pipe.delete(get_cache_key(token))
#         pipe.execute()
#         return True
#     except redis.RedisError:
#         logger.exception("Failed to revoke token")
#         return False


# def is_token_revoked(jti: str, fail_open: bool = True) -> bool:
#     try:
#         return bool(redis_client.exists(f"{TOKEN_BLACKLIST_PREFIX}{jti}"))
#     except redis.RedisError:
#         logger.exception("Revocation check failed")
#         return not fail_open


# def _user_revocation_key(sub: str) -> str:
#     # hashed so emails (PII) never appear in Redis keys or MONITOR output
#     return f"{USER_REVOKED_AFTER_PREFIX}{hashlib.sha256(sub.encode('utf-8')).hexdigest()[:32]}"


# def revoke_all_user_sessions(sub: str, ttl_seconds: int) -> bool:
#     """Invalidate every token issued to `sub` at or before now."""
#     try:
#         redis_client.setex(_user_revocation_key(sub), ttl_seconds, int(time.time()))
#         return True
#     except redis.RedisError:
#         logger.exception("Failed to revoke all sessions")
#         return False


# def is_session_revoked(jti: str | None, sub: str, iat: int, fail_open: bool = True) -> bool:
#     """One Redis round trip: per-token revocation (logout) + per-user revocation (logout-all)."""
#     try:
#         pipe = redis_client.pipeline(transaction=False)
#         pipe.exists(f"{TOKEN_BLACKLIST_PREFIX}{jti or '_'}")
#         pipe.get(_user_revocation_key(sub))
#         token_revoked, revoked_after = pipe.execute()
#     except redis.RedisError:
#         logger.exception("Revocation check failed")
#         return not fail_open

#     if token_revoked:
#         return True
#     return revoked_after is not None and iat <= int(revoked_after)