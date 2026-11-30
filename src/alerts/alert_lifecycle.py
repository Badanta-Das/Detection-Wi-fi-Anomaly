"""
Alert Lifecycle State Machine & Transition Validator.
Enforces deterministic lifecycle transitions, rejection of invalid states,
and idempotent repeated updates across the operational alert lifecycle:
NEW -> ACKNOWLEDGED, INVESTIGATING, DISMISSED
ACKNOWLEDGED -> INVESTIGATING, RESOLVED, DISMISSED
INVESTIGATING -> ACKNOWLEDGED, RESOLVED, DISMISSED
RESOLVED -> INVESTIGATING
DISMISSED -> INVESTIGATING
"""

from enum import Enum
from typing import Dict, Set
import logging

logger = logging.getLogger(__name__)


class AlertStatus(str, Enum):
    NEW = "NEW"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"
    DISMISSED = "DISMISSED"


VALID_STATUSES: Set[str] = {s.value for s in AlertStatus}

# Authoritative Allowed Transitions
ALLOWED_TRANSITIONS: Dict[str, Set[str]] = {
    AlertStatus.NEW.value: {
        AlertStatus.ACKNOWLEDGED.value,
        AlertStatus.INVESTIGATING.value,
        AlertStatus.DISMISSED.value
    },
    AlertStatus.ACKNOWLEDGED.value: {
        AlertStatus.INVESTIGATING.value,
        AlertStatus.RESOLVED.value,
        AlertStatus.DISMISSED.value
    },
    AlertStatus.INVESTIGATING.value: {
        AlertStatus.ACKNOWLEDGED.value,
        AlertStatus.RESOLVED.value,
        AlertStatus.DISMISSED.value
    },
    AlertStatus.RESOLVED.value: {
        AlertStatus.INVESTIGATING.value
    },
    AlertStatus.DISMISSED.value: {
        AlertStatus.INVESTIGATING.value
    }
}


class InvalidLifecycleTransitionError(ValueError):
    """Raised when an alert status transition violates the state machine rules."""
    def __init__(self, from_status: str, to_status: str):
        allowed = sorted(list(ALLOWED_TRANSITIONS.get(from_status, set())))
        msg = (
            f"Invalid lifecycle transition from '{from_status}' to '{to_status}'. "
            f"Allowed target transitions from '{from_status}': {allowed}"
        )
        super().__init__(msg)
        self.from_status = from_status
        self.to_status = to_status
        self.allowed = allowed


class AlertLifecycleManager:
    """
    Validates state machine transitions and enforces idempotency.
    """

    @classmethod
    def validate_transition(cls, from_status: str, to_status: str) -> bool:
        """
        Validates whether transitioning from from_status to to_status is permitted.
        
        Returns:
            True if the transition is allowed.
            False if from_status == to_status (idempotent no-op).
        
        Raises:
            ValueError: If either status is not a recognized AlertStatus.
            InvalidLifecycleTransitionError: If the transition is disallowed.
        """
        from_st = from_status.upper().strip() if from_status else ""
        to_st = to_status.upper().strip() if to_status else ""

        if from_st not in VALID_STATUSES:
            raise ValueError(f"Unrecognized current alert status '{from_status}'. Allowed: {sorted(list(VALID_STATUSES))}")
        if to_st not in VALID_STATUSES:
            raise ValueError(f"Unrecognized target alert status '{to_status}'. Allowed: {sorted(list(VALID_STATUSES))}")

        # Idempotent condition
        if from_st == to_st:
            return False  # Indicates no state change needed

        allowed = ALLOWED_TRANSITIONS.get(from_st, set())
        if to_st not in allowed:
            raise InvalidLifecycleTransitionError(from_st, to_st)

        return True
