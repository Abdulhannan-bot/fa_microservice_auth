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
    TOKEN_CACHE_PREFIX,
    TOKEN_CACHE_TTL,
    TOKEN_LOCK_PREFIX,
    TOKEN_LOCK_TTL,
)
from infrastructure.redis import redis_client

settings = get_settings()
logger = logging.getLogger(__name__)


@dataclass
class CacheResult:
    hit: bool  # key existed (positive or negative)
    valid: bool  # positive entry
    data: dict[str, Any] | None = None
    error: bool = False  # Redis itself failed -> caller should bypass the cache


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
