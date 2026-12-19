import hashlib
import logging
import time

import redis

from core.constants import TOKEN_BLACKLIST_PREFIX, USER_REVOKED_AFTER_PREFIX
from infrastructure.redis.client import redis_client
from infrastructure.redis.token_cache import get_cache_key  # revoke_token also drops the cache entry

logger = logging.getLogger(__name__)


def revoke_token(jti: str, ttl_seconds: int, token: str | None = None) -> bool:
    """
    Denylist a token for the rest of its natural life and drop its cache entry.
    The denylist entry is the source of truth; the cache DEL is hygiene.
    """
    if ttl_seconds <= 0:
        return True
    try:
        pipe = redis_client.pipeline(transaction=True)
        pipe.setex(f"{TOKEN_BLACKLIST_PREFIX}{jti}", ttl_seconds, "1")
        if token:
            pipe.delete(get_cache_key(token))
        pipe.execute()
        return True
    except redis.RedisError:
        logger.exception("Failed to revoke token")
        return False


def is_token_revoked(jti: str, fail_open: bool = True) -> bool:
    try:
        return bool(redis_client.exists(f"{TOKEN_BLACKLIST_PREFIX}{jti}"))
    except redis.RedisError:
        logger.exception("Revocation check failed")
        return not fail_open


def _user_revocation_key(sub: str) -> str:
    # hashed so emails (PII) never appear in Redis keys or MONITOR output
    return f"{USER_REVOKED_AFTER_PREFIX}{hashlib.sha256(sub.encode('utf-8')).hexdigest()[:32]}"


def revoke_all_user_sessions(sub: str, ttl_seconds: int) -> bool:
    """Invalidate every token issued to `sub` at or before now."""
    try:
        redis_client.setex(_user_revocation_key(sub), ttl_seconds, int(time.time()))
        return True
    except redis.RedisError:
        logger.exception("Failed to revoke all sessions")
        return False


def is_session_revoked(jti: str | None, sub: str, iat: int, fail_open: bool = True) -> bool:
    """One Redis round trip: per-token revocation (logout) + per-user revocation (logout-all)."""
    try:
        pipe = redis_client.pipeline(transaction=False)
        pipe.exists(f"{TOKEN_BLACKLIST_PREFIX}{jti or '_'}")
        pipe.get(_user_revocation_key(sub))
        token_revoked, revoked_after = pipe.execute()
    except redis.RedisError:
        logger.exception("Revocation check failed")
        return not fail_open

    if token_revoked:
        return True
    return revoked_after is not None and iat <= int(revoked_after)