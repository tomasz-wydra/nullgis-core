# SPDX-License-Identifier: Apache-2.0
"""Sequence numbers of messages (envelope v4, since 0.16.0).

Every message envelope carries, inside its ciphertext, the sender device's
*series* (``epoch``, 8 random bytes) and a *number* counted separately for
each recipient, starting at 1 with no holes. A receiver that remembers the
highest number per sender notices envelopes that never arrived (dropped by a
relay, or expired after its retention), envelopes that arrived out of order,
and two devices sending with one key (the same number twice). The numbers are
authenticated with the rest of the envelope, so a relay can neither hide a
gap nor invent one.

What this does **not** give:

* recovery — a receiver learns that something is missing, not what;
* the last message — a gap is visible only when a later message from the
  same sender arrives;
* a reason — dropped, expired and sealed-but-never-sent look the same.

Rules for senders (see ``docs/message-envelope.md``):

* one series per device; a new series when the device's state is created
  and whenever it is restored from a backup, so a restored copy never reuses
  numbers its contacts have seen;
* one counter per recipient public key; the number is taken, and the counter
  saved, *before* the envelope leaves the device; a retried send reuses the
  same envelope (and number);
* file packages (:attr:`~nullgis_core.envelope.MessageType.FILE_PACKAGE`) are
  stored objects, not messages, and carry no number.

Rules for receivers: call :func:`observe` only for an envelope the replay
register has just accepted (a replay of the same envelope is not a gap or a
duplicate), and store the returned state together with the message.
"""
from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Protocol, runtime_checkable

from . import keyfile
from .errors import SequenceStoreError

EPOCH_SIZE = 8
MAX_NUMBER = 2 ** 64 - 1
MAX_TRACKED_MISSING = 1000      # missing numbers remembered per sender
MAX_RETIRED_EPOCHS = 8          # earlier series remembered per sender
_ZERO_EPOCH = bytes(EPOCH_SIZE)


def new_epoch() -> bytes:
    """A fresh random series (never all zeros: that marks "no number")."""
    while True:
        epoch = os.urandom(EPOCH_SIZE)
        if epoch != _ZERO_EPOCH:
            return epoch


@dataclass(frozen=True)
class SequenceNumber:
    """Position of one envelope: series of the sender device and number."""

    epoch: bytes
    number: int

    def __post_init__(self) -> None:
        if not isinstance(self.epoch, bytes) or len(self.epoch) != EPOCH_SIZE:
            raise ValueError(f"epoch must be {EPOCH_SIZE} bytes")
        if self.epoch == _ZERO_EPOCH:
            raise ValueError("epoch must not be all zeros")
        if type(self.number) is not int or not 1 <= self.number <= MAX_NUMBER:
            raise ValueError("number must be an integer from 1 to 2**64-1")

    def __repr__(self) -> str:
        return f"SequenceNumber({self.epoch.hex()}:{self.number})"


class ObservationKind(str, Enum):
    FIRST = "first"          # first envelope from this sender: the baseline
    IN_ORDER = "in_order"    # the next number
    GAP = "gap"              # numbers were skipped: ``missing`` envelopes did not arrive (yet)
    LATE = "late"            # fills an earlier gap (arrived out of order)
    DUPLICATE = "duplicate"  # a number already used by another envelope: two devices, one key
    NEW_EPOCH = "new_epoch"  # the sender started a new series (restored or reinstalled)
    OLD_EPOCH = "old_epoch"  # from an earlier series of this sender, arrived late


@dataclass(frozen=True)
class Observation:
    kind: ObservationKind
    sequence: SequenceNumber
    missing: int = 0
    """Envelopes newly found missing: for ``GAP`` the skipped numbers, for
    ``NEW_EPOCH`` the numbers of the new series before this one."""


@dataclass(frozen=True)
class SequenceState:
    """What a receiver remembers about one sender."""

    epoch: bytes
    highest: int
    missing: frozenset[int] = frozenset()
    untracked_below: int = 0
    """Numbers below this that are not in ``missing`` were forgotten (more
    than :data:`MAX_TRACKED_MISSING` gaps): one of them arriving is ``LATE``."""
    retired: tuple[bytes, ...] = ()
    """Earlier series of this sender, newest last."""

    def to_json(self) -> dict:
        return {"epoch": self.epoch.hex(), "highest": self.highest,
                "missing": sorted(self.missing), "untracked_below": self.untracked_below,
                "retired": [e.hex() for e in self.retired]}

    @classmethod
    def from_json(cls, data: dict) -> SequenceState:
        try:
            epoch = bytes.fromhex(data["epoch"])
            state = cls(epoch=epoch, highest=_int(data["highest"]),
                        missing=frozenset(_int(n) for n in data.get("missing", [])),
                        untracked_below=_int(data.get("untracked_below", 0)),
                        retired=tuple(bytes.fromhex(e) for e in data.get("retired", [])))
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise ValueError("invalid sequence state") from exc
        if len(epoch) != EPOCH_SIZE or any(len(e) != EPOCH_SIZE for e in state.retired):
            raise ValueError("invalid sequence state")
        return state


def _int(value) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("not a non-negative integer")
    return value


def _with_missing(missing: frozenset[int], low: int, high: int,
                  untracked_below: int) -> tuple[frozenset[int], int]:
    """Add the numbers ``low..high-1`` to ``missing``, keeping only the newest
    :data:`MAX_TRACKED_MISSING`; anything dropped moves below
    ``untracked_below``. Never builds a range larger than the limit."""
    if high - low > MAX_TRACKED_MISSING:
        low = high - MAX_TRACKED_MISSING
        untracked_below = max(untracked_below, low)
    combined = missing | frozenset(range(low, high))
    if len(combined) > MAX_TRACKED_MISSING:
        kept = sorted(combined)[-MAX_TRACKED_MISSING:]
        combined = frozenset(kept)
        untracked_below = max(untracked_below, kept[0])
    return combined, untracked_below


def observe(state: SequenceState | None,
            sequence: SequenceNumber) -> tuple[SequenceState, Observation]:
    """Compare ``sequence`` with what is known about its sender.

    Returns the new state (store it with the message) and what happened.
    A pure function: the same inputs always give the same outputs.
    """
    if state is None:
        return (SequenceState(sequence.epoch, sequence.number),
                Observation(ObservationKind.FIRST, sequence))
    if sequence.epoch != state.epoch:
        if sequence.epoch in state.retired:
            return state, Observation(ObservationKind.OLD_EPOCH, sequence)
        retired = (*[e for e in state.retired if e != state.epoch], state.epoch)
        missing, untracked = _with_missing(frozenset(), 1, sequence.number, 0)
        new = SequenceState(sequence.epoch, sequence.number, missing, untracked,
                            retired[-MAX_RETIRED_EPOCHS:])
        return new, Observation(ObservationKind.NEW_EPOCH, sequence, sequence.number - 1)
    number = sequence.number
    if number == state.highest + 1:
        return (SequenceState(state.epoch, number, state.missing, state.untracked_below,
                              state.retired),
                Observation(ObservationKind.IN_ORDER, sequence))
    if number > state.highest + 1:
        missing, untracked = _with_missing(state.missing, state.highest + 1, number,
                                           state.untracked_below)
        return (SequenceState(state.epoch, number, missing, untracked, state.retired),
                Observation(ObservationKind.GAP, sequence, number - state.highest - 1))
    if number in state.missing:
        return (SequenceState(state.epoch, state.highest, state.missing - {number},
                              state.untracked_below, state.retired),
                Observation(ObservationKind.LATE, sequence))
    if number < state.untracked_below:
        return state, Observation(ObservationKind.LATE, sequence)
    return state, Observation(ObservationKind.DUPLICATE, sequence)


# ──────────────────────────────────────────────────────────────────
# Stores
# ──────────────────────────────────────────────────────────────────

@runtime_checkable
class SequenceStore(Protocol):
    """Outgoing counters and incoming states of one device.

    ``recipient`` and ``sender`` are opaque strings chosen by the caller;
    :class:`~nullgis_core.EncryptionManager` uses public key hashes. Must be
    safe to call from several threads.
    """

    def next_outgoing(self, recipient: str) -> SequenceNumber:
        """Take the next number for ``recipient`` and persist the counter
        before returning it."""
        ...

    def observe(self, sender: str, sequence: SequenceNumber) -> Observation:
        """Apply :func:`observe` to the stored state of ``sender`` and
        persist the result."""
        ...


@dataclass
class MemorySequenceStore:
    """In-process store with a series of its own. Forgets everything on
    restart, so a restarted sender starts a new series (receivers see
    ``NEW_EPOCH``): fine for tests and short-lived tools."""

    epoch: bytes = field(default_factory=new_epoch)

    def __post_init__(self) -> None:
        self._next: dict[str, int] = {}
        self._received: dict[str, SequenceState] = {}
        self._lock = threading.Lock()

    def next_outgoing(self, recipient: str) -> SequenceNumber:
        with self._lock:
            number = self._next.get(recipient, 1)
            sequence = SequenceNumber(self.epoch, number)
            self._next[recipient] = number + 1
            try:
                self._save()
            except BaseException:
                self._next[recipient] = number
                raise
            return sequence

    def observe(self, sender: str, sequence: SequenceNumber) -> Observation:
        with self._lock:
            before = self._received.get(sender)
            state, observation = observe(before, sequence)
            self._received[sender] = state
            try:
                self._save()
            except BaseException:
                if before is None:
                    del self._received[sender]
                else:
                    self._received[sender] = before
                raise
            return observation

    def state(self, sender: str) -> SequenceState | None:
        with self._lock:
            return self._received.get(sender)

    def _save(self) -> None:
        pass


class JsonFileSequenceStore(MemorySequenceStore):
    """Store persisted as a JSON file, rewritten atomically on every change;
    a reference implementation for :class:`~nullgis_core.EncryptionManager`.

    The series is created in memory and written with the first number given
    out or received (until then nothing on disk depends on it). A copy of the file restored from a
    backup would reuse numbers: delete the file (a new series starts) when
    restoring a data directory. **One process per file**, as for
    :class:`~nullgis_core.envelope.JsonFileReplayStore`.

    File format::

        {"version": 1, "epoch": "<16 hex>", "next": {"<recipient>": n, ...},
         "received": {"<sender>": {"epoch": ..., "highest": ..., "missing": [...],
                                   "untracked_below": ..., "retired": [...]}, ...}}

    A corrupted file raises :class:`SequenceStoreError` instead of starting
    over, because a restarted counter would reuse numbers.
    """

    FORMAT_VERSION = 1

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        data = self._load()
        super().__init__(epoch=data[0] if data else new_epoch())
        if data:
            self._next, self._received = data[1], data[2]

    def _load(self):
        if not self.path.exists():
            return None
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            if not isinstance(raw, dict) or raw.get("version") != self.FORMAT_VERSION:
                raise ValueError("unsupported version")
            epoch = bytes.fromhex(raw["epoch"])
            SequenceNumber(epoch, 1)      # validates the epoch
            counters = {str(k): _int(v) for k, v in raw["next"].items()}
            received = {str(k): SequenceState.from_json(v)
                        for k, v in raw["received"].items()}
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError,
                ValueError, AttributeError) as exc:
            raise SequenceStoreError(
                f"Nie można wczytać numerów sekwencyjnych wiadomości ({self.path})."
            ) from exc
        return epoch, counters, received

    def _save(self) -> None:
        payload = json.dumps({
            "version": self.FORMAT_VERSION, "epoch": self.epoch.hex(), "next": self._next,
            "received": {k: v.to_json() for k, v in self._received.items()},
        }, separators=(",", ":")).encode("utf-8")
        keyfile.write_atomic(self.path, payload)
