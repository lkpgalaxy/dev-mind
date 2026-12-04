import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import IPv6Address, ip_address
from math import ceil

from starlette.requests import Request

from .config import LimitPolicy
from .database import connect


@dataclass(frozen=True)
class LimitResult:
    retry_after_seconds: int = 0

    @property
    def allowed(self) -> bool:
        return self.retry_after_seconds == 0


def client_source(request: Request) -> str:
    if request.client is None:
        return "unknown"
    try:
        address = ip_address(request.client.host)
    except ValueError:
        return "unknown"
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)


async def consume_limit(
    database_url: str,
    operation: str,
    canonical_email: str,
    source: str,
    policy: LimitPolicy,
    now: datetime,
) -> LimitResult:
    buckets = (
        ("email", canonical_email, policy.email_limit, 937201),
        ("source", source, policy.source_limit, 937202),
    )
    async with await connect(database_url) as connection:
        # Lock email, then source, including when a bucket has no row yet.
        # Separate lock namespaces keep hash collisions within one dimension.
        for _, identifier, _, namespace in buckets:
            await connection.execute(
                "SELECT pg_advisory_xact_lock(%s, hashtext(%s))",
                (namespace, json.dumps([operation, identifier])),
            )

        cursor = await connection.execute(
            """
            SELECT dimension, window_ends_at, attempts
            FROM auth_rate_limits
            WHERE operation = %s AND (dimension, identifier) IN
                (('email', %s), ('source', %s))
              AND window_ends_at > %s
            """,
            (operation, canonical_email, source, now),
        )
        active = {dimension: (end, count) for dimension, end, count in await cursor.fetchall()}
        blocked = [
            active[dimension][0]
            for dimension, _, cap, _ in buckets
            if dimension in active and active[dimension][1] >= cap
        ]
        if blocked:
            return LimitResult(ceil((max(blocked) - now).total_seconds()))

        new_end = now + timedelta(seconds=policy.window_seconds)
        for dimension, identifier, _, _ in buckets:
            end, count = active.get(dimension, (new_end, 0))
            await connection.execute(
                """
                INSERT INTO auth_rate_limits
                    (operation, dimension, identifier, window_ends_at, attempts)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (operation, dimension, identifier) DO UPDATE
                SET window_ends_at = EXCLUDED.window_ends_at, attempts = EXCLUDED.attempts
                """,
                (operation, dimension, identifier, end, count + 1),
            )
    return LimitResult()
