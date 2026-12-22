"""Bitemporal interval semantics: half-open [start, end) for valid time and system time."""

from datetime import UTC, datetime


def ensure_utc(dt: datetime | None) -> datetime | None:
    """Normalize naive datetimes to UTC for consistent comparisons."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def intervals_overlap(
    a_start: datetime,
    a_end: datetime | None,
    b_start: datetime,
    b_end: datetime | None,
) -> bool:
    """Return True if half-open intervals [a_start, a_end) and [b_start, b_end) overlap."""
    a_s = ensure_utc(a_start)
    a_e = ensure_utc(a_end)
    b_s = ensure_utc(b_start)
    b_e = ensure_utc(b_end)
    assert a_s is not None and b_s is not None

    a_before_b_end = True if b_e is None else a_s < b_e
    b_before_a_end = True if a_e is None else b_s < a_e
    return a_before_b_end and b_before_a_end


def contains_point(start: datetime, end: datetime | None, point: datetime) -> bool:
    """Return True if point is within half-open interval [start, end)."""
    s = ensure_utc(start)
    e = ensure_utc(end)
    p = ensure_utc(point)
    assert s is not None and p is not None
    if p < s:
        return False
    return True if e is None else p < e


def matches_bitemporal(
    *,
    valid_from: datetime,
    valid_to: datetime | None,
    system_from: datetime,
    system_to: datetime | None,
    valid_as_of: datetime | None,
    recorded_as_of: datetime | None,
    now: datetime | None = None,
) -> bool:
    """Evaluate whether a fact version is visible under the requested bitemporal coordinates."""
    ref = ensure_utc(now) or datetime.now(UTC)
    target_valid = ensure_utc(valid_as_of) or ref
    target_recorded = ensure_utc(recorded_as_of)

    valid_ok = contains_point(valid_from, valid_to, target_valid)
    if not valid_ok:
        return False

    if target_recorded is None:
        # Current system view: only open system versions (system_to is None)
        return system_to is None
    return contains_point(system_from, system_to, target_recorded)
