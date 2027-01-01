"""Persistent WireGuard peer accounting and quota/expiry enforcement."""

import asyncio
import logging
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .compat import UTC
from .models import Service, ServiceTrafficState, utcnow
from .runtime import get_provisioner_for_service, get_runtime_settings
from .wireguard import PeerSpec, PeerStats, Provisioner, get_provisioner

logger = logging.getLogger(__name__)

# Some older RouterOS releases expose 32-bit peer counters. A decrease close
# to that boundary is treated as a wrap; other decreases are treated as a reset
# to a new epoch. The window avoids turning an ordinary reset into a 4-GiB
# charge while still accounting for a wrap between two polls.
ROUTEROS_32BIT_WRAP = 1 << 32
WRAP_DETECTION_WINDOW = 1 << 30


def counter_delta(previous: int, current: int) -> int:
    """Return bytes observed since the previous poll without going negative.

    RouterOS counters are cumulative, but older RouterOS versions can reset
    them on restart/disable and some versions wrap 32-bit counters. Normal
    increases are subtracted. A near-4-GiB decrease is calculated modularly;
    any other decrease starts a new epoch and counts only the new value. This
    avoids negative deltas and never adds the old epoch a second time.
    """
    if previous < 0 or current < 0:
        raise ValueError("WireGuard counters cannot be negative.")
    if current >= previous:
        return current - previous
    if (
        previous < ROUTEROS_32BIT_WRAP
        and previous >= ROUTEROS_32BIT_WRAP - WRAP_DETECTION_WINDOW
        and current < WRAP_DETECTION_WINDOW
    ):
        return ROUTEROS_32BIT_WRAP - previous + current
    # Reset/rollover outside the recognizable 32-bit wrap window: rebase to
    # the new epoch rather than subtracting the old cumulative value.
    return current


def _peer(service: Service) -> PeerSpec:
    return PeerSpec(
        username=service.username,
        public_key=service.public_key,
        address=service.address,
        service_ref=service.service_ref,
    )


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class TrafficController:
    """Poll MikroTik peers and persist consumption before enforcing limits."""

    def __init__(
        self,
        session_factory,
        provisioner_factory=get_provisioner,
        poll_interval: float = 60,
    ):
        self._session_factory = session_factory
        self._provisioner_factory = provisioner_factory
        self._poll_interval = poll_interval
        self._lock = asyncio.Lock()

    async def run(self) -> None:
        """Run until cancelled; a failed poll is retried on the next interval."""
        while True:
            try:
                await self.sync_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - keep polling after a failed poll
                logger.warning("Traffic controller poll failed (%s)", type(exc).__name__)
            await asyncio.sleep(self._poll_interval)

    async def sync_once(self) -> None:
        """Synchronize all currently active services once.

        Each service has its own transaction so one router/peer failure does
        not roll back accounting for other services. The asyncio lock prevents
        overlapping polls inside this process.
        """
        async with self._lock:
            async with self._session_factory() as session:
                runtime = await get_runtime_settings(session)
                # Server-associated services are polled through their saved
                # snapshot even when the legacy global provisioner is local or
                # unset. Only unassociated legacy services use the global gate.
                result = await session.execute(
                    select(Service.id).where(Service.is_active.is_(True))
                )
                service_ids = list(result.scalars())

            for service_id in service_ids:
                async with self._session_factory() as session:
                    service = await session.get(Service, service_id)
                    if service is None or not service.is_active:
                        continue
                    try:
                        server_id = getattr(service, "mikrotik_server_id", None)
                        if server_id is not None:
                            provisioner = await get_provisioner_for_service(
                                session, service
                            )
                        elif runtime.provisioner.lower() == "mikrotik":
                            provisioner = self._provisioner_factory(runtime)
                        else:
                            # Preserve the old behavior for legacy local or
                            # unconfigured installations.
                            continue
                        outcome = await self.sync_service(
                            session, service, provisioner
                        )
                        await session.commit()
                        if outcome != "ok":
                            logger.info(
                                "Service %s deactivated: %s",
                                service.service_ref,
                                outcome,
                            )
                    except Exception as exc:  # noqa: BLE001 - isolate each service poll
                        await session.rollback()
                        logger.warning(
                            "Could not synchronize service %s (%s)",
                            service_id,
                            type(exc).__name__,
                        )

    async def sync_service(
        self,
        session: AsyncSession,
        service: Service,
        provisioner: Provisioner,
        now: datetime | None = None,
    ) -> str:
        """Update one service and return ok, quota, or expired.

        The caller owns the transaction. Revocation is performed before the
        inactive state is committed, so a failed RouterOS operation is retried
        instead of silently leaving an expired peer enabled.
        """
        now = now or utcnow()
        if now.tzinfo is None:
            now = now.replace(tzinfo=UTC)
        peer = _peer(service)

        if _as_utc(service.expires_at) <= now:
            await asyncio.to_thread(provisioner.revoke, peer)
            service.is_active = False
            return "expired"

        stats: PeerStats = await asyncio.to_thread(
            provisioner.read_peer_stats, peer
        )
        state = await session.get(ServiceTrafficState, service.id)
        if state is None:
            # Existing installations may not have a snapshot yet. Start at the
            # current cumulative values rather than charging them for traffic
            # that happened before this controller was deployed.
            state = ServiceTrafficState(
                service_id=service.id,
                baseline_rx=stats.rx,
                baseline_tx=stats.tx,
                last_rx=stats.rx,
                last_tx=stats.tx,
                last_sync_at=now,
            )
            session.add(state)
        else:
            if stats.rx < state.last_rx or stats.tx < state.last_tx:
                logger.warning(
                    "Counter reset/rollover detected for service %s; rebasing",
                    service.service_ref,
                )
            rx_delta = counter_delta(state.last_rx, stats.rx)
            tx_delta = counter_delta(state.last_tx, stats.tx)
            service.traffic_used_bytes = (
                max(0, service.traffic_used_bytes or 0) + rx_delta + tx_delta
            )
            state.last_rx = stats.rx
            state.last_tx = stats.tx
            state.last_sync_at = now

        if (
            service.traffic_total_bytes > 0
            and service.traffic_used_bytes >= service.traffic_total_bytes
        ):
            await asyncio.to_thread(provisioner.revoke, peer)
            service.is_active = False
            return "quota"
        return "ok"
