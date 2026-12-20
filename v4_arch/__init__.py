"""v4 Carrier-First Architecture for pc-edge-gateway.

Self-contained package designed to sit cleanly alongside legacy v3 modules
without modifying live services or runtime configuration.
"""

from .carriers import (
    DEFAULT_LEGACY_BEGIN,
    DEFAULT_LEGACY_END,
    DeclarativeRouter,
    EnvelopeData,
    EnvelopeError,
    HealthState,
    InstanceAlreadyRunningError,
    MonotonicEnvelope,
    PeerChannel,
    PeerChannelRegistry,
    ReconcilerConfig,
    RouteReconciler,
    RouteRule,
    SequenceStore,
    SingleInstanceLock,
    StageResult,
    atomic_write_text,
    run_stage,
)
from .gateway_v4 import (
    EdgeGatewayV4,
    GatewayConfig,
    RecoverySink,
    SelfCheckError,
    run_self_checks,
)
from .presence_slot import (
    NoopPresence,
    PresenceAdapter,
    TrayPresence,
    build_presence_adapter,
)

__all__ = [
    "DEFAULT_LEGACY_BEGIN",
    "DEFAULT_LEGACY_END",
    "DeclarativeRouter",
    "EdgeGatewayV4",
    "EnvelopeData",
    "EnvelopeError",
    "GatewayConfig",
    "HealthState",
    "InstanceAlreadyRunningError",
    "MonotonicEnvelope",
    "NoopPresence",
    "PeerChannel",
    "PeerChannelRegistry",
    "PresenceAdapter",
    "ReconcilerConfig",
    "RecoverySink",
    "RouteReconciler",
    "RouteRule",
    "SelfCheckError",
    "SequenceStore",
    "SingleInstanceLock",
    "StageResult",
    "TrayPresence",
    "atomic_write_text",
    "build_presence_adapter",
    "run_self_checks",
    "run_stage",
]
