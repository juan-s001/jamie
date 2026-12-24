"""Rules of Engagement (roe.yaml) policy engine, canonical signing, and tool capability matrix."""

from jamie.policy.gateway import (
    DEFAULT_ROLE_TOOLS,
    PolicyEngine,
    PolicyViolationError,
    classify_cp2_intrusive,
)
from jamie.policy.roe import (
    RoEConfig,
    RoEValidationError,
    canonical_roe_bytes,
    is_blocked_metadata_host,
    load_roe,
    sign_roe_hmac,
    verify_roe_authorization,
)

__all__ = [
    "DEFAULT_ROLE_TOOLS",
    "PolicyEngine",
    "PolicyViolationError",
    "RoEConfig",
    "RoEValidationError",
    "canonical_roe_bytes",
    "classify_cp2_intrusive",
    "is_blocked_metadata_host",
    "load_roe",
    "sign_roe_hmac",
    "verify_roe_authorization",
]
