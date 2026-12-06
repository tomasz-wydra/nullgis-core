# SPDX-License-Identifier: Apache-2.0
"""Sequence numbers: observation, stores, envelope v4 fields and the
EncryptionManager integration (nullgis-core 0.16.0)."""
from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from nacl.public import PrivateKey

from nullgis_core import (
    DecryptionError,
    EncryptionManager,
    JsonFileSequenceStore,
    MemorySequenceStore,
    MessageType,
    ObservationKind,
    SequenceNumber,
    SequenceState,
    SequenceStoreError,
    envelope,
    sequence,
)
from nullgis_core.sequence import MAX_RETIRED_EPOCHS, MAX_TRACKED_MISSING, new_epoch, observe

from .vectors import generate_sequence_vectors as vectors

E1 = bytes([1] * 8)
E2 = bytes([2] * 8)
K = ObservationKind


def seq(n: int, epoch: bytes = E1) -> SequenceNumber:
    return SequenceNumber(epoch, n)


def run(*numbers, epoch=E1, state=None):
    """Observe ``numbers`` in turn; return the final state and the kinds."""
    kinds = []
    for n in numbers:
        state, obs = observe(state, seq(n, epoch) if isinstance(n, int) else n)
        kinds.append(obs.kind)
    return state, kinds


# ─────────────────────────────────────────────────────────────────
# SequenceNumber
# ─────────────────────────────────────────────────────────────────

class TestSequenceNumber:

    @pytest.mark.parametrize("epoch", [b"", bytes(7), bytes(9), "a" * 8, bytes(8)])
    def test_bad_epoch(self, epoch):
        with pytest.raises(ValueError):
            SequenceNumber(epoch, 1)

    @pytest.mark.parametrize("number", [0, -1, 2 ** 64, 1.0, True, "1"])
    def test_bad_number(self, number):
        with pytest.raises(ValueError):
            SequenceNumber(E1, number)

    def test_limits(self):
        assert SequenceNumber(E1, 1).number == 1
        assert SequenceNumber(E1, 2 ** 64 - 1).number == sequence.MAX_NUMBER

    def test_new_epoch_is_random_and_valid(self):
        a, b = new_epoch(), new_epoch()
        assert len(a) == 8 and a != b
        SequenceNumber(a, 1)


# ─────────────────────────────────────────────────────────────────
# observe()
# ─────────────────────────────────────────────────────────────────

class TestObserve:

    def test_first_and_in_order(self):
        state, kinds = run(1, 2, 3)
        assert kinds == [K.FIRST, K.IN_ORDER, K.IN_ORDER]
        assert state == SequenceState(E1, 3)

    def test_first_need_not_be_one(self):
        """Joining mid-series (e.g. a contact added later) is the baseline."""
        state, kinds = run(42, 43)
        assert kinds == [K.FIRST, K.IN_ORDER]

    def test_gap_counts_missing(self):
        state, obs = observe(SequenceState(E1, 2), seq(6))
        assert obs.kind is K.GAP and obs.missing == 3
        assert state.highest == 6 and state.missing == {3, 4, 5}

    def test_late_fills_gap_once(self):
        state, kinds = run(1, 4, 3, 2, 3)
        assert kinds == [K.FIRST, K.GAP, K.LATE, K.LATE, K.DUPLICATE]
        assert state.missing == frozenset()

    def test_duplicate_of_highest_and_older(self):
        _, kinds = run(1, 2, 2, 1)
        assert kinds[2:] == [K.DUPLICATE, K.DUPLICATE]

    def test_duplicate_does_not_change_state(self):
        before = SequenceState(E1, 5, frozenset({3}))
        after, obs = observe(before, seq(4))
        assert obs.kind is K.DUPLICATE and after == before

    def test_new_epoch_retires_old_one(self):
        state, obs = observe(SequenceState(E1, 9), seq(3, E2))
        assert obs.kind is K.NEW_EPOCH and obs.missing == 2
        assert state == SequenceState(E2, 3, frozenset({1, 2}), 0, (E1,))

    def test_new_epoch_starting_at_one_has_nothing_missing(self):
        state, obs = observe(SequenceState(E1, 9), seq(1, E2))
        assert obs.kind is K.NEW_EPOCH and obs.missing == 0 and not state.missing

    def test_old_epoch_after_switch(self):
        state, _ = run(1, 2, seq(1, E2))
        after, obs = observe(state, seq(3))
        assert obs.kind is K.OLD_EPOCH and after == state

    def test_switching_back_to_retired_epoch_is_old(self):
        """A device cannot go back to an earlier series: an envelope from one
        is late, never a new start."""
        state, _ = run(1, seq(1, E2))
        _, obs = observe(state, seq(50))
        assert obs.kind is K.OLD_EPOCH

    def test_retired_epochs_are_bounded(self):
        state = None
        epochs = [bytes([i + 1] * 8) for i in range(MAX_RETIRED_EPOCHS + 3)]
        for e in epochs:
            state, _ = observe(state, seq(1, e))
        assert len(state.retired) == MAX_RETIRED_EPOCHS
        assert state.retired == tuple(epochs[-MAX_RETIRED_EPOCHS - 1:-1])

    def test_missing_is_bounded_for_huge_gap(self):
        state, obs = observe(SequenceState(E1, 1), seq(2 ** 64 - 1))
        assert obs.kind is K.GAP and obs.missing == 2 ** 64 - 3
        assert len(state.missing) == MAX_TRACKED_MISSING
        assert min(state.missing) == state.untracked_below == 2 ** 64 - 1 - MAX_TRACKED_MISSING

    def test_forgotten_numbers_arrive_as_late(self):
        state, _ = observe(SequenceState(E1, 1), seq(5000))
        assert 10 not in state.missing
        after, obs = observe(state, seq(10))
        assert obs.kind is K.LATE and after == state

    def test_missing_is_bounded_across_gaps(self):
        state = SequenceState(E1, 1)
        for n in range(3, 3 + 2 * (MAX_TRACKED_MISSING + 10), 2):    # every other number lost
            state, _ = observe(state, seq(n))
        assert len(state.missing) == MAX_TRACKED_MISSING
        assert min(state.missing) == state.untracked_below
        _, obs = observe(state, seq(2))
        assert obs.kind is K.LATE

    def test_state_json_roundtrip(self):
        state = SequenceState(E2, 7, frozenset({3, 5}), 2, (E1,))
        assert SequenceState.from_json(json.loads(json.dumps(state.to_json()))) == state

    @pytest.mark.parametrize("data", [
        {}, {"epoch": "zz", "highest": 1}, {"epoch": "01" * 8, "highest": -1},
        {"epoch": "01" * 7, "highest": 1}, {"epoch": "01" * 8, "highest": "1"},
        {"epoch": "01" * 8, "highest": 1, "retired": ["01"]},
        {"epoch": "01" * 8, "highest": 1, "missing": [1.5]},
    ])
    def test_state_json_invalid(self, data):
        with pytest.raises(ValueError):
            SequenceState.from_json(data)


# ─────────────────────────────────────────────────────────────────
# Stores
# ─────────────────────────────────────────────────────────────────

class TestMemoryStore:

    def test_counters_per_recipient(self):
        store = MemorySequenceStore(epoch=E1)
        assert [store.next_outgoing("a").number for _ in range(3)] == [1, 2, 3]
        assert store.next_outgoing("b") == seq(1)

    def test_observe_keeps_state_per_sender(self):
        store = MemorySequenceStore()
        assert store.observe("a", seq(1)).kind is K.FIRST
        assert store.observe("b", seq(5)).kind is K.FIRST
        assert store.observe("a", seq(3)).kind is K.GAP
        assert store.state("a").missing == {2}
        assert store.state("c") is None

    def test_each_store_has_its_own_epoch(self):
        assert MemorySequenceStore().epoch != MemorySequenceStore().epoch

    def test_failed_save_rolls_back(self):
        class Failing(MemorySequenceStore):
            fail = False

            def _save(self):
                if self.fail:
                    raise OSError("disk full")

        store = Failing(epoch=E1)
        store.next_outgoing("a")
        store.observe("s", seq(1))
        store.fail = True
        with pytest.raises(OSError):
            store.next_outgoing("a")
        with pytest.raises(OSError):
            store.observe("s", seq(2))
        with pytest.raises(OSError):
            store.observe("new", seq(1))
        store.fail = False
        assert store.next_outgoing("a").number == 2
        assert store.state("s") == SequenceState(E1, 1)
        assert store.state("new") is None

    def test_is_a_sequence_store(self):
        assert isinstance(MemorySequenceStore(), sequence.SequenceStore)


class TestJsonFileStore:

    def test_nothing_on_disk_until_used(self, tmp_path):
        JsonFileSequenceStore(tmp_path / "s.json")
        assert not (tmp_path / "s.json").exists()

    def test_persists_epoch_counters_and_states(self, tmp_path):
        path = tmp_path / "s.json"
        store = JsonFileSequenceStore(path)
        store.next_outgoing("bob")
        store.observe("bob", seq(1))
        store.observe("bob", seq(4))

        again = JsonFileSequenceStore(path)
        assert again.epoch == store.epoch
        assert again.next_outgoing("bob") == SequenceNumber(store.epoch, 2)
        assert again.state("bob") == SequenceState(E1, 4, frozenset({2, 3}))
        raw = json.loads(path.read_text("utf-8"))
        assert raw["version"] == 1 and raw["next"] == {"bob": 3}

    def test_deleting_the_file_starts_a_new_series(self, tmp_path):
        path = tmp_path / "s.json"
        first = JsonFileSequenceStore(path)
        first.next_outgoing("bob")
        path.unlink()
        second = JsonFileSequenceStore(path)
        assert second.epoch != first.epoch
        assert second.next_outgoing("bob").number == 1

    @pytest.mark.parametrize("content", [
        "", "{", "[]", '{"version": 2}', '{"version": 1}',
        '{"version": 1, "epoch": "0000000000000000", "next": {}, "received": {}}',
        '{"version": 1, "epoch": "0101010101010101", "next": {"a": -1}, "received": {}}',
        '{"version": 1, "epoch": "0101010101010101", "next": {}, "received": {"a": {}}}',
    ])
    def test_corrupt_file_is_an_error(self, tmp_path, content):
        path = tmp_path / "s.json"
        path.write_text(content, encoding="utf-8")
        with pytest.raises(SequenceStoreError):
            JsonFileSequenceStore(path)

    def test_invalid_utf8_is_an_error(self, tmp_path):
        path = tmp_path / "s.json"
        path.write_bytes(b"\xff\xfe")
        with pytest.raises(SequenceStoreError):
            JsonFileSequenceStore(path)


# ─────────────────────────────────────────────────────────────────
# Envelope v4 fields
# ─────────────────────────────────────────────────────────────────

@pytest.fixture
def pair():
    a, b = PrivateKey.generate(), PrivateKey.generate()
    return (a, b.public_key), (b, a.public_key)


class TestEnvelopeSequence:

    def test_sequence_roundtrip(self, pair):
        sealed = envelope.seal(*pair[0], "hej", sequence=seq(7, E2))
        assert sealed.sequence == seq(7, E2)
        opened = envelope.open_envelope(*pair[1], sealed.ciphertext)
        assert opened.sequence == seq(7, E2) and opened.observation is None

    @pytest.mark.parametrize("type_", [MessageType.TEXT, MessageType.FILE_DESCRIPTOR, 200])
    def test_messages_require_a_sequence(self, pair, type_):
        with pytest.raises(ValueError, match="sequence"):
            envelope.seal(*pair[0], "x", type=type_)

    def test_file_package_rejects_a_sequence(self, pair):
        with pytest.raises(ValueError):
            envelope.seal(*pair[0], "x", type=MessageType.FILE_PACKAGE, sequence=seq(1))

    def test_file_package_has_no_sequence(self, pair):
        sealed = envelope.seal(*pair[0], "x", type=MessageType.FILE_PACKAGE)
        opened = envelope.open_envelope(*pair[1], sealed.ciphertext)
        assert sealed.sequence is None and opened.sequence is None

    def test_overhead(self, pair):
        sealed = envelope.seal(*pair[0], "", sequence=seq(1))
        assert len(base64.b64decode(sealed.ciphertext)) == envelope.OVERHEAD

    def _forge(self, pair, content_type, epoch, number):
        a = pair[0][0]
        inner = (envelope.HEADER + bytes([content_type]) + bytes(a.public_key) + bytes(16)
                 + (10 ** 12).to_bytes(8, "big") + epoch + number.to_bytes(8, "big") + b"x")
        from nacl.public import Box
        raw = envelope.HEADER + bytes(Box(a, pair[0][1]).encrypt(inner))
        return base64.b64encode(raw).decode()

    @pytest.mark.parametrize("epoch,number", [(bytes(8), 1), (E1, 0), (bytes(8), 0)])
    def test_message_with_invalid_sequence_is_rejected(self, pair, epoch, number):
        with pytest.raises(DecryptionError):
            envelope.open_envelope(*pair[1], self._forge(pair, 1, epoch, number))

    @pytest.mark.parametrize("epoch,number", [(E1, 1), (bytes(8), 1), (E1, 0)])
    def test_file_package_with_a_sequence_is_rejected(self, pair, epoch, number):
        with pytest.raises(DecryptionError):
            envelope.open_envelope(*pair[1], self._forge(pair, 3, epoch, number))

    def test_largest_number_opens(self, pair):
        opened = envelope.open_envelope(*pair[1], self._forge(pair, 1, E1, 2 ** 64 - 1))
        assert opened.sequence == seq(2 ** 64 - 1)


# ─────────────────────────────────────────────────────────────────
# EncryptionManager
# ─────────────────────────────────────────────────────────────────

@pytest.fixture
def two(tmp_path):
    alice = EncryptionManager(data_dir=str(tmp_path / "alice"))
    bob = EncryptionManager(data_dir=str(tmp_path / "bob"))
    alice.add_contact("Bob", bob.export_public_key())
    bob.add_contact("Alice", alice.export_public_key())
    return alice, bob


class TestManager:

    def test_numbers_per_contact_and_observation(self, two):
        alice, bob = two
        sent = [alice.encrypt_message("Bob", f"m{i}") for i in range(3)]
        assert [m.sequence.number for m in sent] == [1, 2, 3]
        assert len({m.sequence.epoch for m in sent}) == 1

        first = bob.decrypt_message("Alice", sent[0].ciphertext)
        assert first.observation.kind is K.FIRST
        third = bob.decrypt_message("Alice", sent[2].ciphertext)
        assert third.observation.kind is K.GAP and third.observation.missing == 1
        second = bob.decrypt_message("Alice", sent[1].ciphertext)
        assert second.observation.kind is K.LATE

    def test_file_package_takes_no_number(self, two):
        alice, bob = two
        package = alice.encrypt_message("Bob", "pkg", type=MessageType.FILE_PACKAGE)
        assert package.sequence is None
        assert alice.encrypt_message("Bob", "m").sequence.number == 1
        assert bob.open_package("Alice", package.ciphertext) == "pkg"

    def test_record_false_then_mark_seen(self, two):
        alice, bob = two
        m = alice.encrypt_message("Bob", "m")
        checked = bob.decrypt_message("Alice", m.ciphertext, record=False)
        assert checked.observation is None
        assert bob.mark_seen("Alice", checked).kind is K.FIRST

    def test_replay_is_not_observed(self, two):
        alice, bob = two
        m = alice.encrypt_message("Bob", "m")
        bob.decrypt_message("Alice", m.ciphertext)
        with pytest.raises(DecryptionError):
            bob.decrypt_message("Alice", m.ciphertext)
        assert alice_next(alice, bob).observation.kind is K.IN_ORDER

    def test_counter_survives_restart(self, tmp_path, two):
        alice, _ = two
        alice.encrypt_message("Bob", "m")
        again = EncryptionManager(data_dir=str(tmp_path / "alice"))
        assert again.encrypt_message("Bob", "m").sequence.number == 2

    def test_custom_store(self, tmp_path):
        store = MemorySequenceStore(epoch=E2)
        mgr = EncryptionManager(data_dir=str(tmp_path / "c"), sequence_store=store)
        other = EncryptionManager(data_dir=str(tmp_path / "d"))
        mgr.add_contact("D", other.export_public_key())
        assert mgr.encrypt_message("D", "x").sequence == seq(1, E2)
        assert not (tmp_path / "c" / "sequences.json").exists()

    def test_clone_is_detected(self, tmp_path, two):
        """Two devices with one key and one copied store send the same
        number: the receiver sees a duplicate."""
        alice, bob = two
        clone = EncryptionManager(data_dir=str(tmp_path / "clone"),
                                  sequence_store=MemorySequenceStore(epoch=alice.sequence_store.epoch))
        clone.private_key = alice.private_key
        clone.add_contact("Bob", bob.export_public_key())
        bob.decrypt_message("Alice", alice.encrypt_message("Bob", "real").ciphertext)
        copied = clone.encrypt_message("Bob", "clone")
        assert bob.decrypt_message("Alice", copied.ciphertext).observation.kind is K.DUPLICATE

    def test_failed_seal_does_not_use_a_number(self, two):
        """Text that cannot be encoded fails before a number is taken, so the
        next message does not leave a gap at the recipient."""
        alice, bob = two
        bob.decrypt_message("Alice", alice.encrypt_message("Bob", "one").ciphertext)
        with pytest.raises(UnicodeEncodeError):
            alice.encrypt_message("Bob", "lone surrogate " + chr(0xD800))
        with pytest.raises(envelope.UnsupportedMessageType):
            alice.encrypt_message("Bob", "x", type=0)
        assert alice_next(alice, bob).observation.kind is K.IN_ORDER

    @pytest.mark.parametrize("record", [True, False])
    def test_sequence_store_failure_keeps_the_message(self, tmp_path, two, caplog, record):
        """The message is already in the replay store when the number is
        observed: a store error is logged, the message still comes back."""
        alice, _ = two

        class Broken(MemorySequenceStore):
            def observe(self, sender, number):
                raise SequenceStoreError("disk full")

        bob = EncryptionManager(data_dir=str(tmp_path / "bob2"), sequence_store=Broken())
        bob.add_contact("Alice", alice.export_public_key())
        alice.add_contact("Bob2", bob.export_public_key())
        m = alice.encrypt_message("Bob2", "hello")
        if record:
            got = bob.decrypt_message("Alice", m.ciphertext)
            assert got.text == "hello" and got.observation is None
        else:
            got = bob.decrypt_message("Alice", m.ciphertext, record=False)
            assert bob.mark_seen("Alice", got) is None
        assert "Sequence store failed" in caplog.text
        with pytest.raises(DecryptionError):   # recorded: a redelivery is a replay
            bob.decrypt_message("Alice", m.ciphertext)

    def test_mark_seen_prunes_the_replay_store(self, tmp_path):
        now = [1_800_000_000.0]
        alice = EncryptionManager(data_dir=str(tmp_path / "a"), clock=lambda: now[0])
        replay = envelope.MemoryReplayStore()
        bob = EncryptionManager(data_dir=str(tmp_path / "b"), replay_store=replay,
                                clock=lambda: now[0])
        alice.add_contact("Bob", bob.export_public_key())
        bob.add_contact("Alice", alice.export_public_key())
        for _ in range(5):
            m = alice.encrypt_message("Bob", "m")
            bob.mark_seen("Alice", bob.decrypt_message("Alice", m.ciphertext, record=False))
            now[0] += 24 * 3600
        assert len(replay) == 5
        now[0] += bob.max_message_age
        m = alice.encrypt_message("Bob", "late")
        bob.mark_seen("Alice", bob.decrypt_message("Alice", m.ciphertext, record=False))
        assert len(replay) == 1


def alice_next(alice, bob):
    return bob.decrypt_message("Alice", alice.encrypt_message("Bob", "next").ciphertext)


# ─────────────────────────────────────────────────────────────────
# Test vectors
# ─────────────────────────────────────────────────────────────────

class TestVectors:

    @pytest.fixture(scope="class")
    def stored(self):
        path = Path(__file__).parent / "vectors" / "sequence-v1.json"
        return json.loads(path.read_text(encoding="utf-8"))

    def test_deterministic_values_match(self, stored):
        built = vectors.build()
        for key, value in built.items():
            assert stored[key] == value, key

    def test_envelopes_open(self, stored):
        me = PrivateKey(base64.b64decode(stored["recipient_private_key"]))
        sender = PrivateKey(base64.b64decode(stored["sender_private_key"])).public_key
        for case in stored["envelopes"]:
            opened = envelope.open_envelope(me, sender, case["ciphertext"])
            assert opened.text == case["text"]
            assert opened.message_id == case["message_id"]
            assert opened.timestamp_ms == case["timestamp_ms"]
            assert int(opened.type) == case["type"]
            if case["number"]:
                assert opened.sequence == SequenceNumber(bytes.fromhex(case["epoch"]),
                                                         case["number"])
            else:
                assert opened.sequence is None

    def test_observe_steps(self, stored):
        state = None
        for step in stored["observe"]:
            state, obs = observe(state, SequenceNumber(bytes.fromhex(step["epoch"]),
                                                       step["number"]))
            assert obs.kind.value == step["kind"]
            assert obs.missing == step["missing"]
            assert state == SequenceState.from_json(step["state"])
