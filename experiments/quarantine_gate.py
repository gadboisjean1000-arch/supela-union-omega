"""Experimental conservative quarantine gate; not part of Supela canon.
No external side effects. Human authority is supplied by the caller, not inferred.
"""
from dataclasses import dataclass, replace
from enum import Enum

class Status(str, Enum):
    UNKNOWN = 'UNKNOWN'
    QUARANTINED = 'QUARANTINED'
    RELEASED = 'RELEASED'
    REJECTED = 'REJECTED'

@dataclass(frozen=True)
class Record:
    action_id: str
    status: Status = Status.UNKNOWN
    revision: int = 0
    reason: str = ''


def quarantine(record: Record, reason: str) -> Record:
    if record.status in (Status.RELEASED, Status.REJECTED):
        raise ValueError('terminal record; new review required')
    return replace(record, status=Status.QUARANTINED,
                   revision=record.revision + 1, reason=reason)


def decide(record: Record, decision: Status, *, human_authorized: bool) -> Record:
    if record.status != Status.QUARANTINED:
        raise ValueError('not quarantined')
    if not human_authorized:
        raise PermissionError('human authorization required')
    if decision not in (Status.RELEASED, Status.REJECTED):
        raise ValueError('invalid decision')
    return replace(record, status=decision, revision=record.revision + 1)


def may_execute(record: Record) -> bool:
    return record.status == Status.RELEASED
