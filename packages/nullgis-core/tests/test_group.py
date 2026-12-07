"""Tests for group messages and receipts (nullgis_core.group)."""
import json
from dataclasses import replace
from pathlib import Path

import pytest
from nacl.public import PrivateKey

from nullgis_core import (
    GroupPermissionError,
    InvalidOrgDocument,
    MessageType,
    OrgVerificationError,
    UnsupportedOrgDocument,
    envelope,
    group,
    org,
)
from nullgis_core._codec import b64url_encode

from .test_org import NOW, Device, directory, issue
from .vectors import generate_group_vectors as vectors

ALL = bytes([0xD0] * 16)
IR = bytes([0xD1] * 16)
from nullgis_core.sequence import SequenceNumber

SEQ = SequenceNumber(b"" * 8, 1)


def _seal(*args, **kw):
    """``envelope.seal`` with a sequence number for message types (v4)."""
    if kw.get("type", MessageType.TEXT) != MessageType.FILE_PACKAGE:
        kw.setdefault("sequence", SEQ)
    return envelope.seal(*args, **kw)



@pytest.fixture
def org_key():
    return org.generate_org_key()


@pytest.fixture
def setup(org_key):
    """Anna (admin), Jan, Ewa; groups "Wszyscy" (everyone writes) and
    "Zespół IR" (Jan and Ewa, only admins write)."""
    anna, jan, ewa = Device(), Device(), Device()
    certs = {
        "anna": issue(org_key, anna, "Anna Nowak", "admin"),
        "jan": issue(org_key, jan, "Jan Kowalski"),
        "ewa": issue(org_key, ewa, "Ewa Lis"),
    }
    d = directory(org_key, list(certs.values()), groups=[
        org.Group(ALL, "Wszyscy", all_members=True),
        org.Group(IR, "Zespół IR", members=(jan.member_id, ewa.member_id),
                  senders=org.GroupSenders(roles=("admin",))),
    ])
    return {"anna": anna, "jan": jan, "ewa": ewa}, certs, d


def _send(devices, certs, who="jan", group_id=ALL, text="Wyłączcie VPN do SCADA.", **kw):
    kw.setdefault("now", NOW)
    return group.create_message(devices[who].sk, certs[who], group_id, text, **kw)


def _resign(device, data, context=group.CONTEXT_MESSAGE):
    body = {k: v for k, v in data.items() if k != "sig"}
    return org.canonical_json(org._sign(device.sign, context, body))


# ─────────────────────────────────────────────────────────────────
# Group message
# ─────────────────────────────────────────────────────────────────

class TestMessage:

    def test_round_trip_and_verify(self, setup):
        devices, certs, d = setup
        msg = _send(devices, certs, text="Linia 1\r\nLinia 2\tkoniec", ack_required=True)
        assert msg.text == "Linia 1\nLinia 2    koniec"
        data = json.loads(msg.to_json())
        assert data["lines"] == ["Linia 1", "Linia 2    koniec"]
        assert "text" not in data and len(msg.message_id) == 16
        ok = group.verify_message(d, msg.to_json(), devices["jan"].box_b64,
                                  my_member_id=devices["ewa"].member_id, now=NOW)
        assert ok.message == msg and ok.sender == certs["jan"]
        assert ok.message.ack_required

    def test_same_message_id_for_every_recipient(self, setup):
        devices, certs, _d = setup
        mid = bytes(range(16))
        a = _send(devices, certs, message_id=mid)
        assert a.message_id == mid
        assert group.parse_message(a.to_json()) == a

    def test_inside_an_envelope(self, setup):
        devices, certs, d = setup
        msg = _send(devices, certs)
        wire = _seal(devices["jan"].sk, devices["ewa"].sk.public_key, msg.to_json(),
                             type=MessageType.GROUP_MESSAGE)
        opened = envelope.open_envelope(devices["ewa"].sk, devices["jan"].sk.public_key,
                                        wire.ciphertext)
        assert opened.type == MessageType.GROUP_MESSAGE == 7
        group.verify_message(d, opened.text, devices["jan"].sk.public_key, now=NOW)

    def test_other_key_for_the_certificate(self, setup):
        devices, certs, d = setup
        msg = _send(devices, certs)
        with pytest.raises(OrgVerificationError, match="innego klucza"):
            group.verify_message(d, msg.to_json(), devices["ewa"].box_b64, now=NOW)

    def test_tampered_text_or_group(self, setup):
        devices, certs, d = setup
        data = json.loads(_send(devices, certs).to_json())
        data["lines"] = ["Włączcie VPN."]
        with pytest.raises(OrgVerificationError, match="Podpis"):
            group.verify_message(d, org.canonical_json(data), devices["jan"].box_b64, now=NOW)

    def test_signature_from_another_context_is_rejected(self, setup):
        devices, certs, d = setup
        data = json.loads(_send(devices, certs).to_json())
        forged = _resign(devices["jan"], data, context=org.CONTEXT_CERT)
        with pytest.raises(OrgVerificationError):
            group.verify_message(d, forged, devices["jan"].box_b64, now=NOW)

    def test_sender_without_right_to_write(self, setup):
        devices, certs, d = setup
        msg = _send(devices, certs, group_id=IR)
        with pytest.raises(GroupPermissionError, match="brak uprawnień"):
            group.verify_message(d, msg.to_json(), devices["jan"].box_b64, now=NOW)
        ok = _send(devices, certs, who="anna", group_id=IR)
        group.verify_message(d, ok.to_json(), devices["anna"].box_b64,
                             my_member_id=devices["jan"].member_id, now=NOW)

    def test_recipient_outside_the_group(self, setup):
        devices, certs, d = setup
        msg = _send(devices, certs, who="anna", group_id=IR)
        with pytest.raises(GroupPermissionError, match="nie należy"):
            group.verify_message(d, msg.to_json(), devices["anna"].box_b64,
                                 my_member_id=devices["anna"].member_id, now=NOW)

    def test_unknown_group_and_other_organisation(self, setup, org_key):
        devices, certs, d = setup
        msg = _send(devices, certs, group_id=bytes(16))
        with pytest.raises(GroupPermissionError, match="Nieznana"):
            group.verify_message(d, msg.to_json(), devices["jan"].box_b64, now=NOW)
        other_key = org.generate_org_key()
        other = directory(other_key, [issue(other_key, devices["jan"])],
                          groups=[org.Group(ALL, "Wszyscy", all_members=True)])
        with pytest.raises(OrgVerificationError, match="innej organizacji"):
            group.verify_message(other, _send(devices, certs).to_json(),
                                 devices["jan"].box_b64, now=NOW)

    def test_revoked_or_lapsed_sender(self, setup, org_key):
        devices, certs, d = setup
        msg = _send(devices, certs)
        revoked = directory(org_key, [certs["anna"], certs["ewa"]], version=2,
                            revoked=[org.Revocation(certs["jan"].serial, NOW, "lost_device")],
                            groups=list(d.groups))
        with pytest.raises(GroupPermissionError, match="aktywnego"):
            group.verify_message(revoked, msg.to_json(), devices["jan"].box_b64, now=NOW)
        late = NOW + 2 * 365 * 24 * 3600
        with pytest.raises(GroupPermissionError):
            group.verify_message(d, msg.to_json(), devices["jan"].box_b64, now=late)

    def test_old_serial_after_renewal_still_accepted(self, setup, org_key):
        devices, certs, d = setup
        msg = _send(devices, certs)
        renewed = issue(org_key, devices["jan"], "Jan Kowalski", issued_at=NOW + 60)
        d2 = directory(org_key, [certs["anna"], certs["jan"], renewed, certs["ewa"]],
                       version=2, groups=list(d.groups))
        assert group.verify_message(d2, msg.to_json(), devices["jan"].box_b64,
                                    now=NOW).sender == certs["jan"]

    def test_create_refuses_foreign_certificate_and_bad_text(self, setup):
        devices, certs, _d = setup
        with pytest.raises(ValueError):
            group.create_message(devices["ewa"].sk, certs["jan"], ALL, "x")
        for text in ("", "   \n ", "a" * (group.MAX_TEXT_CHARS + 1), "zły\x00znak",
                     "\n" * group.MAX_LINES + "x"):
            with pytest.raises(InvalidOrgDocument):
                _send(devices, certs, text=text)

    @pytest.mark.parametrize("change", [
        lambda d: d.update(v=2),
        lambda d: d.update(kind="file"),
        lambda d: d.update(extra=1),
        lambda d: d.pop("ack_required"),
        lambda d: d.update(lines=[]),
        lambda d: d.update(lines="x"),
        lambda d: d.update(ack_required=1),
        lambda d: d.update(message_id="AAAA"),
    ])
    def test_malformed(self, setup, change):
        devices, certs, _d = setup
        data = json.loads(_send(devices, certs).to_json())
        change(data)
        with pytest.raises((InvalidOrgDocument, UnsupportedOrgDocument)):
            group.parse_message(org.canonical_json(data))

    def test_non_canonical_rejected(self, setup):
        devices, certs, _d = setup
        pretty = json.dumps(json.loads(_send(devices, certs).to_json()), indent=1,
                            ensure_ascii=False)
        with pytest.raises(InvalidOrgDocument):
            group.parse_message(pretty)

    def test_recipients_exclude_sender(self, setup):
        devices, _certs, d = setup
        out = group.recipients(d, ALL, exclude_member_ids=[devices["jan"].member_id], now=NOW)
        assert {c.name for c in out} == {"Anna Nowak", "Ewa Lis"}
        assert {c.name for c in group.recipients(d, IR, now=NOW)} == {"Jan Kowalski", "Ewa Lis"}

    def test_recipients_one_copy_per_device_after_renewal(self, setup, org_key):
        """Audit 2026-12-07 #10: the old and the renewed certificate of one
        device are both in the directory; the device gets one copy, under the
        renewed certificate, and messages signed under the old serial still
        verify."""
        devices, certs, d = setup
        msg = _send(devices, certs)
        renewed = issue(org_key, devices["jan"], "Jan Kowalski", issued_at=NOW + 60)
        d2 = directory(org_key, [certs["anna"], certs["jan"], renewed, certs["ewa"]],
                       version=2, groups=list(d.groups))
        out = group.recipients(d2, ALL, exclude_member_ids=[devices["anna"].member_id],
                               now=NOW + 60)
        assert sorted(out, key=lambda c: c.serial) == sorted([renewed, certs["ewa"]],
                                                             key=lambda c: c.serial)
        assert group.verify_message(d2, msg.to_json(), devices["jan"].box_b64,
                                    my_member_id=devices["ewa"].member_id,
                                    now=NOW + 60).sender == certs["jan"]

    @pytest.mark.parametrize("body", [
        '{"a":' + "1" * 5000 + "}",
        '{"a":' + "[" * 2000 + "]" * 2000 + "}",
        '{"a":' + "[" * 200_000 + "]" * 200_000 + "}",
    ], ids=["big-int", "nested-2000", "nested-200000"])
    def test_big_integer_and_deep_nesting_are_invalid(self, body):
        """Audit 2026-12-07 #3: the shared parser maps every decode error."""
        for parse in (group.parse_message, group.parse_receipt):
            with pytest.raises(InvalidOrgDocument):
                parse(body)


# ─────────────────────────────────────────────────────────────────
# Receipts
# ─────────────────────────────────────────────────────────────────

class TestReceipt:

    def _ids(self, n):
        return [bytes([i] * 16) for i in range(1, n + 1)]

    def test_merge_sort_and_verify(self, setup):
        devices, certs, d = setup
        m1, m2, m3 = self._ids(3)
        receipt = group.create_receipt(devices["ewa"].sk, certs["ewa"], ALL, [
            (m2, group.DELIVERED, NOW), (m1, group.DELIVERED, NOW),
            (m2, group.READ, NOW + 5), (m1, group.ACKNOWLEDGED, NOW + 9),
            (m1, group.READ, NOW + 7), (m3, group.READ, NOW + 2),
        ])
        assert [(e.message_id, e.state, e.at) for e in receipt.entries] == sorted(
            [(m1, group.ACKNOWLEDGED, NOW + 9), (m2, group.READ, NOW + 5),
             (m3, group.READ, NOW + 2)], key=lambda e: b64url_encode(e[0]))
        ok = group.verify_receipt(d, receipt.to_json(), devices["ewa"].box_b64, now=NOW)
        assert ok.sender == certs["ewa"] and ok.receipt == receipt
        data = json.loads(receipt.to_json())
        assert [("sig" in e) for e in data["entries"]] == [
            e.state == group.ACKNOWLEDGED for e in receipt.entries]

    def test_ack_is_evidence_for_a_third_party(self, setup):
        devices, certs, _d = setup
        (m1,) = self._ids(1)
        receipt = group.create_receipt(devices["ewa"].sk, certs["ewa"], ALL,
                                       [(m1, group.ACKNOWLEDGED, NOW)])
        entry = receipt.entries[0]
        group.verify_ack(certs["ewa"], receipt, entry)
        with pytest.raises(OrgVerificationError):
            group.verify_ack(certs["jan"], receipt, entry)
        moved = replace(entry, at=NOW + 1)
        with pytest.raises(OrgVerificationError, match="Podpis"):
            group.verify_ack(certs["ewa"], receipt, moved)
        other = replace(receipt, group_id=IR)
        with pytest.raises(OrgVerificationError):
            group.verify_ack(certs["ewa"], other, entry)

    def test_forged_ack_signature_rejected(self, setup):
        devices, certs, d = setup
        (m1,) = self._ids(1)
        data = json.loads(group.create_receipt(devices["ewa"].sk, certs["ewa"], ALL, [
            (m1, group.ACKNOWLEDGED, NOW)]).to_json())
        data["entries"][0]["at"] = NOW + 100
        with pytest.raises(OrgVerificationError):
            group.verify_receipt(d, org.canonical_json(data), devices["ewa"].box_b64, now=NOW)

    def test_receipt_from_another_key_or_revoked(self, setup, org_key):
        devices, certs, d = setup
        receipt = group.create_receipt(devices["ewa"].sk, certs["ewa"], ALL,
                                       [(self._ids(1)[0], group.READ, NOW)])
        with pytest.raises(OrgVerificationError):
            group.verify_receipt(d, receipt.to_json(), devices["jan"].box_b64, now=NOW)
        revoked = directory(org_key, [certs["anna"], certs["jan"]], version=2,
                            revoked=[org.Revocation(certs["ewa"].serial, NOW, "other")],
                            groups=list(d.groups))
        with pytest.raises(GroupPermissionError):
            group.verify_receipt(revoked, receipt.to_json(), devices["ewa"].box_b64, now=NOW)

    def test_limits_and_bad_input(self, setup):
        devices, certs, _d = setup
        ewa = devices["ewa"].sk
        with pytest.raises(ValueError):
            group.create_receipt(ewa, certs["ewa"], ALL, [])
        with pytest.raises(ValueError):
            group.create_receipt(ewa, certs["ewa"], ALL, [(bytes(16), "seen", NOW)])
        with pytest.raises(ValueError):
            group.create_receipt(ewa, certs["ewa"], ALL, [
                (m, group.DELIVERED, NOW) for m in
                (i.to_bytes(16, "big") for i in range(group.MAX_RECEIPT_ENTRIES + 1))])
        full = group.create_receipt(ewa, certs["ewa"], ALL, [
            (i.to_bytes(16, "big"), group.ACKNOWLEDGED, NOW)
            for i in range(group.MAX_RECEIPT_ENTRIES)])
        assert len(full.to_json()) <= group.MAX_RECEIPT_BYTES
        with pytest.raises(ValueError):
            group.create_receipt(PrivateKey.generate(), certs["ewa"], ALL,
                                 [(bytes(16), group.READ, NOW)])

    @pytest.mark.parametrize("change", [
        lambda d: d.update(entries=[]),
        lambda d: d["entries"].append(dict(d["entries"][0])),          # duplicate
        lambda d: d["entries"][0].update(state="seen"),
        lambda d: d["entries"][0].update(sig="A" * 86),                 # sig on "read"
        lambda d: d.update(v=2),
        lambda d: d.update(extra=True),
    ])
    def test_malformed(self, setup, change):
        devices, certs, _d = setup
        data = json.loads(group.create_receipt(devices["ewa"].sk, certs["ewa"], ALL, [
            (self._ids(1)[0], group.READ, NOW)]).to_json())
        change(data)
        with pytest.raises((InvalidOrgDocument, UnsupportedOrgDocument)):
            group.parse_receipt(org.canonical_json(data))

    def test_state_order(self):
        assert [group.state_rank(s) for s in group.STATES] == [0, 1, 2]
        assert MessageType.GROUP_RECEIPT == 8


def test_group_message_fits_relay_payload_after_sealing(setup):
    devices, certs, _d = setup
    msg = _send(devices, certs, text="ż" * group.MAX_TEXT_CHARS)
    wire = _seal(devices["jan"].sk, devices["ewa"].sk.public_key, msg.to_json(),
                         type=MessageType.GROUP_MESSAGE)
    assert len(wire.ciphertext) <= 64 * 1024


# ─────────────────────────────────────────────────────────────────
# Test vectors
# ─────────────────────────────────────────────────────────────────

class TestVectors:

    @pytest.fixture(scope="class")
    def stored(self):
        path = Path(__file__).parent / "vectors" / "group-v1.json"
        return json.loads(path.read_text(encoding="utf-8"))

    def test_deterministic_values_match(self, stored):
        built = vectors.build()
        for key, value in built.items():
            assert stored[key] == value, key

    def test_stored_documents_verify(self, stored):
        d = org.parse_directory(stored["directory"], stored["org_key"])
        verified = group.verify_message(d, stored["group_message"], stored["sender_box_key"],
                                        now=stored["now"])
        assert verified.message.text == stored["group_message_text"]
        receipt = group.verify_receipt(d, stored["receipt"], stored["receipt_box_key"],
                                       now=stored["now"])
        assert [e.state for e in receipt.receipt.entries] == stored["receipt_states"]
