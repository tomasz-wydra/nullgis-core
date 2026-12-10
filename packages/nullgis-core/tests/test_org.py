"""Tests for organisation certificates, the directory, groups and enrolment."""
import base64
import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest
from nacl.public import PrivateKey
from nacl.signing import SigningKey

from nullgis_core import (
    DirectoryConflict,
    DirectoryRollback,
    GroupPermissionError,
    InvalidOrgDocument,
    InvalidQrPayload,
    MessageType,
    NullgisError,
    OrgError,
    OrgVerificationError,
    UnsupportedOrgDocument,
    envelope,
    org,
    qr_payload,
    signing,
)
from nullgis_core._codec import b64url_decode, b64url_encode

from .vectors import generate_org_vectors as vectors

NOW = 1_800_000_000
DAY = 24 * 60 * 60
YEAR = 365 * DAY
RELAY = "https://nullgis.example.org"
from nullgis_core.sequence import SequenceNumber

SEQ = SequenceNumber(b"" * 8, 1)


def _seal(*args, **kw):
    """``envelope.seal`` with a sequence number for message types (v4)."""
    if kw.get("type", MessageType.TEXT) != MessageType.FILE_PACKAGE:
        kw.setdefault("sequence", SEQ)
    return envelope.seal(*args, **kw)



# ─────────────────────────────────────────────────────────────────
# Fixtures and helpers
# ─────────────────────────────────────────────────────────────────

@pytest.fixture
def org_key():
    return org.generate_org_key()


class Device:
    def __init__(self, member_id=None):
        self.sk = PrivateKey.generate()
        self.sign = signing.derive_signing_key(self.sk)
        self.member_id = member_id or org.new_id()

    @property
    def box_b64(self):
        return base64.b64encode(bytes(self.sk.public_key)).decode()


def issue(org_key, device, name="Jan Kowalski", role="member", *, issued_at=NOW,
          not_after=NOW + YEAR, **kw):
    return org.issue_certificate(
        org_key, member_id=device.member_id, name=name, role=role,
        box_key=device.sk.public_key, sign_key=device.sign.verify_key,
        issued_at=issued_at, not_after=not_after, **kw)


def directory(org_key, members, version=1, **kw):
    kw.setdefault("org_name", "Ciepłownia Miejska")
    kw.setdefault("issued_at", NOW)
    kw.setdefault("expires_at", NOW + 7 * DAY)
    kw.setdefault("relays", [RELAY])
    return org.sign_directory(org_key, version=version, members=members, **kw)


def resign(org_key, data, context=org.CONTEXT_DIRECTORY):
    """Re-sign a modified document dict, as a forger with the key could."""
    body = {k: v for k, v in data.items() if k != "sig"}
    return org.canonical_json(org._sign(org_key, context, body))


@pytest.fixture
def team(org_key):
    admin, jan, ewa = Device(), Device(), Device()
    certs = {
        "admin": issue(org_key, admin, "Anna Nowak", "admin"),
        "jan": issue(org_key, jan, "Jan Kowalski", title="Dyżurny SCADA"),
        "ewa": issue(org_key, ewa, "Ewa Lis"),
    }
    return {"admin": admin, "jan": jan, "ewa": ewa}, certs


# ─────────────────────────────────────────────────────────────────
# Canonical JSON
# ─────────────────────────────────────────────────────────────────

class TestCanonicalJson:

    def test_sorted_compact_utf8(self):
        assert org.canonical_json({"b": 1, "a": "ł\"\\"}) == '{"a":"ł\\"\\\\","b":1}'.encode()

    @pytest.mark.parametrize("bad", [1.0, None, -1, 2**53, "a\nb", "\x7f", "\ud800",
                                     {1: "x"}, {"ł": 1}, (1,)])
    def test_rejects_values_outside_the_subset(self, bad):
        with pytest.raises(InvalidOrgDocument):
            org.canonical_json({"x": bad} if not isinstance(bad, dict) else bad)

    # Audit 2026-12-07 #3: every decode error must be InvalidOrgDocument.
    # ValueError from the int-string limit (Python 3.11+, over 4300 digits)
    # or RecursionError used to escape and stop a mailbox loop.
    BIG_INT = '{"a":' + "1" * 5000 + "}"

    @pytest.mark.parametrize("text", [
        BIG_INT,
        BIG_INT.encode(),
        '{"a":[' + "1" * 5000 + "]}",
        '{"a":' + "[" * 2000 + "]" * 2000 + "}",       # json.loads accepts, re-encoding recurses
        '{"a":' + "[" * 200_000 + "]" * 200_000 + "}",  # json.loads recurses
        '{"a":' + '{"b":' * 2000 + "1" + "}" * 2000 + "}",
        b'{"a":"\xff"}', b'{"a":"\xed\xa0\x80"}',      # not UTF-8, encoded surrogate
        '{"a":"\ud800"}', "\ud800",
    ], ids=["big-int", "big-int-bytes", "big-int-in-list", "nested-2000", "nested-200000",
            "nested-objects", "not-utf8", "utf8-surrogate", "escaped-surrogate", "lone-surrogate"])
    def test_parse_errors_are_invalid_documents(self, text):
        with pytest.raises(InvalidOrgDocument):
            org._parse_canonical(text, 10 * 1024 * 1024)

    @pytest.mark.parametrize("parse", [org.parse_certificate, org.parse_directory])
    @pytest.mark.parametrize("text", [
        BIG_INT, '{"a":' + "[" * 2000 + "]" * 2000 + "}",
        '{"a":' + "[" * 4000 + "]" * 4000 + "}",
    ], ids=["big-int", "nested-2000", "nested-4000"])
    def test_signed_documents_refuse_big_integers_and_nesting(self, org_key, parse, text):
        with pytest.raises(InvalidOrgDocument):
            parse(text, org_key.verify_key)

    @pytest.mark.parametrize("text", ['{"a":' + "1" * 1000 + "}",
                                      '{"a":' + "[" * 500 + "]" * 500 + "}"],
                             ids=["big-int", "nested-500"])
    def test_directory_changed_refuses_big_integer_and_nesting(self, text):
        with pytest.raises(InvalidOrgDocument):
            org.parse_directory_changed(text)

    def test_parser_requires_canonical_form(self, org_key, team):
        text = team[1]["jan"].to_json()
        pretty = json.dumps(json.loads(text), indent=1, ensure_ascii=False)
        with pytest.raises(InvalidOrgDocument, match="kanoniczn"):
            org.parse_certificate(pretty, org_key.verify_key)

    def test_parser_rejects_escaped_non_ascii(self, org_key, team):
        text = team[1]["jan"].to_json()
        escaped = json.dumps(json.loads(text), sort_keys=True, separators=(",", ":"))
        assert escaped != text
        with pytest.raises(InvalidOrgDocument):
            org.parse_certificate(escaped, org_key.verify_key)

    def test_parser_rejects_duplicate_keys(self, org_key, team):
        text = team[1]["jan"].to_json()
        with pytest.raises(InvalidOrgDocument):
            org.parse_certificate('{"v":1,' + text[1:], org_key.verify_key)

    @pytest.mark.parametrize("text", ["", "[]", "1", "{", '{"v":1.5}', '{"v":NaN}', b"\xff"])
    def test_garbage(self, org_key, text):
        with pytest.raises(InvalidOrgDocument):
            org.parse_certificate(text, org_key.verify_key)

    def test_size_limit(self, org_key):
        with pytest.raises(InvalidOrgDocument, match="za duży"):
            org.parse_certificate("x" * (org.MAX_CERT_BYTES + 1), org_key.verify_key)

    def test_errors_are_nullgis_errors(self):
        assert issubclass(InvalidOrgDocument, OrgError)
        assert issubclass(UnsupportedOrgDocument, InvalidOrgDocument)
        assert issubclass(DirectoryRollback, OrgVerificationError)
        assert issubclass(OrgError, NullgisError)


# ─────────────────────────────────────────────────────────────────
# Organisation key
# ─────────────────────────────────────────────────────────────────

class TestOrgKey:

    def test_org_id_is_sha256_of_the_key(self, org_key):
        import hashlib
        raw = bytes(org_key.verify_key)
        assert org.org_id(raw) == b64url_encode(hashlib.sha256(raw).digest())
        assert org.org_id(b64url_encode(raw)) == org.org_id(org_key.verify_key)

    def test_fingerprint_is_hex_of_org_id(self, org_key):
        fp = org.org_fingerprint(org_key.verify_key)
        raw = base64.urlsafe_b64decode(org.org_id(org_key.verify_key) + "=")
        assert fp.replace(" ", "") == raw.hex().upper()
        assert len(fp.split()) == 16

    def test_bad_key(self):
        with pytest.raises(ValueError):
            org.org_id(b"\0" * 31)


# ─────────────────────────────────────────────────────────────────
# Certificates
# ─────────────────────────────────────────────────────────────────

class TestCertificate:

    def test_round_trip(self, org_key, team):
        devices, certs = team
        cert = certs["jan"]
        parsed = org.parse_certificate(cert.to_json(), org_key.verify_key)
        assert parsed == cert
        assert parsed.box_key_b64 == devices["jan"].box_b64
        assert parsed.issuer == parsed.org_id == org.org_id(org_key.verify_key)
        assert parsed.title == "Dyżurny SCADA"
        assert not parsed.is_admin and certs["admin"].is_admin

    def test_empty_title_is_omitted(self, team):
        assert "title" not in json.loads(team[1]["ewa"].to_json())

    def test_accepts_base64_keys(self, org_key):
        d = Device()
        cert = org.issue_certificate(
            org_key, member_id=d.member_id, name="X", role="member", box_key=d.box_b64,
            sign_key=signing.encode_verify_key(d.sign.verify_key),
            not_after=NOW + YEAR, issued_at=NOW)
        assert cert.box_key == bytes(d.sk.public_key)
        assert cert.sign_key == bytes(d.sign.verify_key)

    def test_other_organisation(self, team):
        with pytest.raises(OrgVerificationError, match="innej organizacji"):
            org.parse_certificate(team[1]["jan"].to_json(), org.generate_org_key().verify_key)

    def test_forged_signature(self, org_key, team):
        data = json.loads(team[1]["jan"].to_json())
        data["role"] = "admin"
        text = org.canonical_json(data)
        with pytest.raises(OrgVerificationError, match="Podpis"):
            org.parse_certificate(text, org_key.verify_key)

    def test_signature_from_another_context(self, org_key, team):
        data = json.loads(team[1]["jan"].to_json())
        text = resign(org_key, data, context=org.CONTEXT_DIRECTORY)
        with pytest.raises(OrgVerificationError):
            org.parse_certificate(text, org_key.verify_key)

    def test_unknown_issuer(self, org_key, team):
        data = json.loads(team[1]["jan"].to_json())
        data["issuer"] = b64url_encode(b"\1" * 32)
        with pytest.raises(OrgVerificationError, match="wystawca"):
            org.parse_certificate(resign(org_key, data, org.CONTEXT_CERT), org_key.verify_key)

    @pytest.mark.parametrize("change", [
        {"extra": 1}, {"role": "owner"}, {"name": ""}, {"name": " Jan"},
        {"name": "x" * 129}, {"title": ""}, {"serial": "AAAA"},
        {"box_key": b64url_encode(b"\0" * 31)}, {"not_after": NOW},
        {"relay_url": RELAY}, {"issued_at": True}, {"issued_at": -1},
    ])
    def test_malformed_fields(self, org_key, team, change):
        data = json.loads(team[1]["jan"].to_json())
        data.update(change)
        with pytest.raises(InvalidOrgDocument):
            org.parse_certificate(resign(org_key, data, org.CONTEXT_CERT), org_key.verify_key)

    @pytest.mark.parametrize("missing", ["v", "serial", "member_id", "issuer", "sig"])
    def test_missing_field(self, org_key, team, missing):
        data = json.loads(team[1]["jan"].to_json())
        del data[missing]
        with pytest.raises(InvalidOrgDocument):
            org.parse_certificate(org.canonical_json(data), org_key.verify_key)

    def test_newer_version(self, org_key, team):
        data = json.loads(team[1]["jan"].to_json())
        data["v"] = 3
        with pytest.raises(UnsupportedOrgDocument, match="Zaktualizuj"):
            org.parse_certificate(resign(org_key, data, org.CONTEXT_CERT), org_key.verify_key)

    def test_version_1_with_relay_is_refused(self, org_key, team):
        data = json.loads(team[1]["jan"].to_json())
        data.update(v=1, relay_url=RELAY)
        with pytest.raises(UnsupportedOrgDocument, match="od nowa"):
            org.parse_certificate(resign(org_key, data, org.CONTEXT_CERT), org_key.verify_key)

    def test_issue_refuses_invalid_fields(self, org_key):
        with pytest.raises(InvalidOrgDocument):
            issue(org_key, Device(), role="root")

    def test_status(self, org_key):
        cert = issue(org_key, Device(), issued_at=NOW, not_after=NOW + YEAR)
        S = org.CertStatus
        assert cert.status(NOW - org.CLOCK_SKEW) is S.VALID
        assert cert.status(NOW - org.CLOCK_SKEW - 1) is S.NOT_YET_VALID
        assert cert.status(NOW + YEAR) is S.VALID
        assert cert.status(NOW + YEAR + 1) is S.EXPIRED
        assert cert.status(NOW + YEAR + org.CERT_GRACE_PERIOD) is S.EXPIRED
        assert cert.status(NOW + YEAR + org.CERT_GRACE_PERIOD + 1) is S.LAPSED
        assert S.VALID.active and S.EXPIRED.active
        assert not S.LAPSED.active and not S.NOT_YET_VALID.active


# ─────────────────────────────────────────────────────────────────
# Directory
# ─────────────────────────────────────────────────────────────────

class TestRelays:
    """v2: the organisation's relays are in the directory, order = priority."""

    def test_order_is_kept_and_first_is_primary(self, org_key, team):
        relays = ["https://zapas.example.org", "https://a.example.org"]
        d = directory(org_key, team[1].values(), relays=relays)
        parsed = org.parse_directory(d.to_json(), org_key.verify_key)
        assert parsed.relays == tuple(relays)
        assert parsed.primary_relay == "https://zapas.example.org"
        assert json.loads(d.to_json())["relays"] == relays

    def test_certificate_has_no_relay(self, team):
        assert "relay_url" not in json.loads(team[1]["jan"].to_json())

    @pytest.mark.parametrize("relays", [
        "https://x", [], ["https://a", "https://b", "https://c", "https://d"],
        ["ftp://x"], ["https://u:p@x"], [" https://x"], [""], [1],
        ["https://x.org", "https://X.org/"], ["https://x.org", "https://x.org:443"],
    ])
    def test_malformed_relays(self, org_key, team, relays):
        data = json.loads(directory(org_key, team[1].values()).to_json())
        data["relays"] = relays
        with pytest.raises(InvalidOrgDocument):
            org.parse_directory(resign(org_key, data), org_key.verify_key)

    def test_sign_directory_refuses_duplicates(self, org_key, team):
        with pytest.raises(InvalidOrgDocument, match="dwa razy"):
            directory(org_key, team[1].values(), relays=[RELAY, RELAY + "/"])

    def test_three_relays_and_other_paths_are_fine(self, org_key, team):
        relays = ["https://x.org", "https://x.org/b", "http://y.org:8080"]
        assert directory(org_key, team[1].values(), relays=relays).relays == tuple(relays)

    def test_missing_relays(self, org_key, team):
        data = json.loads(directory(org_key, team[1].values()).to_json())
        del data["relays"]
        with pytest.raises(InvalidOrgDocument):
            org.parse_directory(resign(org_key, data), org_key.verify_key)

    def test_relay_change_is_an_event_and_needs_no_new_certificates(self, org_key, team):
        old = directory(org_key, team[1].values())
        new = directory(org_key, team[1].values(), version=2,
                        relays=["https://nowy.example.org", RELAY])
        update = org.verify_update(old, new.to_json(), org_key.verify_key)
        assert [e.kind for e in update.events] == [org.EventKind.RELAYS_CHANGED]
        assert new.members == old.members

    def test_relay_cannot_be_changed_without_the_key(self, org_key, team):
        data = json.loads(directory(org_key, team[1].values()).to_json())
        data["relays"] = ["https://evil.example.org"]
        with pytest.raises(OrgVerificationError, match="Podpis"):
            org.parse_directory(org.canonical_json(data), org_key.verify_key)

    def test_version_1_directory_is_refused(self, org_key, team):
        data = json.loads(directory(org_key, team[1].values()).to_json())
        data["v"] = 1
        del data["relays"]
        with pytest.raises(UnsupportedOrgDocument, match="od nowa"):
            org.parse_directory(resign(org_key, data), org_key.verify_key)


class TestDirectory:

    def test_round_trip(self, org_key, team):
        devices, certs = team
        d = directory(org_key, certs.values())
        parsed = org.parse_directory(d.to_json(), org_key.verify_key)
        assert parsed == d and parsed.digest == d.digest
        serials = [b64url_encode(c.serial) for c in parsed.members]
        assert serials == sorted(serials)
        assert parsed.find_by_box_key(devices["jan"].box_b64) == certs["jan"]
        assert parsed.find_by_box_key(PrivateKey.generate().public_key) is None
        assert parsed.certificates_for(devices["ewa"].member_id) == (certs["ewa"],)

    def test_expiry_warns_only(self, org_key, team):
        d = directory(org_key, team[1].values(), expires_at=NOW + DAY)
        assert not d.is_expired(NOW + DAY)
        assert d.is_expired(NOW + DAY + 1)
        # Still parses and verifies after expiry.
        org.parse_directory(d.to_json(), org_key.verify_key)

    def test_other_organisation(self, team):
        d = directory(org.generate_org_key(), [])
        with pytest.raises(OrgVerificationError, match="innej organizacji"):
            org.parse_directory(d.to_json(), team[1]["jan"].sign_key)

    def test_forged_directory(self, org_key, team):
        d = directory(org_key, team[1].values())
        data = json.loads(d.to_json())
        data["version"] = 99
        with pytest.raises(OrgVerificationError, match="katalogu"):
            org.parse_directory(org.canonical_json(data), org_key.verify_key)

    def test_certificate_of_another_org_inside(self, org_key, team):
        foreign = issue(org.generate_org_key(), Device())
        data = json.loads(directory(org_key, team[1].values()).to_json())
        data["members"].append(foreign.to_dict())
        data["members"].sort(key=lambda m: m["serial"])
        with pytest.raises(OrgVerificationError):
            org.parse_directory(resign(org_key, data), org_key.verify_key)

    def test_revoked_member_is_refused(self, org_key, team):
        jan = team[1]["jan"]
        with pytest.raises(OrgVerificationError, match="unieważniony"):
            directory(org_key, team[1].values(),
                      revoked=[org.Revocation(jan.serial, NOW, "lost_device")])

    def test_key_of_two_people_is_refused(self, org_key, team):
        devices, certs = team
        thief = Device()
        thief.sk, thief.sign = devices["jan"].sk, devices["jan"].sign
        with pytest.raises(OrgVerificationError, match="dwóch osób"):
            directory(org_key, [certs["jan"], issue(org_key, thief, "Mallory")])

    def test_signing_key_of_two_people_is_refused(self, org_key, team):
        devices, certs = team
        other = Device()
        other.sign = devices["jan"].sign
        with pytest.raises(OrgVerificationError, match="podpisu"):
            directory(org_key, [certs["jan"], issue(org_key, other, "Mallory")])

    def test_one_box_key_with_two_signing_keys_is_refused(self, org_key, team):
        devices, certs = team
        twin = Device(member_id=devices["jan"].member_id)
        twin.sk = devices["jan"].sk
        with pytest.raises(OrgVerificationError, match="dwa różne"):
            directory(org_key, [certs["jan"], issue(org_key, twin)])

    def test_two_certificates_of_one_person(self, org_key, team):
        devices, certs = team
        renewed = issue(org_key, devices["jan"], issued_at=NOW + DAY)
        laptop = issue(org_key, Device(member_id=devices["jan"].member_id), "Jan (laptop)")
        d = directory(org_key, [certs["jan"], renewed, laptop])
        assert len(d.certificates_for(devices["jan"].member_id)) == 3
        assert d.find_by_box_key(devices["jan"].sk.public_key) == renewed

    def test_unsorted_or_duplicate_members(self, org_key, team):
        data = json.loads(directory(org_key, team[1].values()).to_json())
        data["members"].reverse()
        with pytest.raises(InvalidOrgDocument, match="posortowana"):
            org.parse_directory(resign(org_key, data), org_key.verify_key)
        data["members"] = [data["members"][0]] * 2
        with pytest.raises(InvalidOrgDocument):
            org.parse_directory(resign(org_key, data), org_key.verify_key)

    @pytest.mark.parametrize("change", [
        {"version": 0}, {"expires_at": NOW}, {"org_name": ""}, {"policy": {}},
        {"policy": {"allow_external_contacts": 1}}, {"revoked": [{"serial": "x"}]},
        {"groups": [{"group_id": b64url_encode(b"\1" * 16), "name": "G"}]},
        {"members": {}}, {"extra": []},
    ])
    def test_malformed_fields(self, org_key, team, change):
        data = json.loads(directory(org_key, team[1].values()).to_json())
        data.update(change)
        with pytest.raises(InvalidOrgDocument):
            org.parse_directory(resign(org_key, data), org_key.verify_key)

    def test_revocation_reason(self, org_key):
        with pytest.raises(InvalidOrgDocument):
            directory(org_key, [], revoked=[org.Revocation(org.new_id(), NOW, "bored")])

    def test_policy(self, org_key):
        d = directory(org_key, [], policy=org.Policy(allow_external_contacts=False))
        assert org.parse_directory(d.to_json(), org_key.verify_key).policy.allow_external_contacts is False


# ─────────────────────────────────────────────────────────────────
# Groups
# ─────────────────────────────────────────────────────────────────

class TestGroups:

    @pytest.fixture
    def setup(self, org_key, team):
        devices, certs = team
        everyone = org.Group(org.new_id(), "Wszyscy", all_members=True)
        ir = org.Group(org.new_id(), "Zespół IR",
                       members=(devices["jan"].member_id, devices["admin"].member_id))
        notices = org.Group(org.new_id(), "Komunikaty", all_members=True,
                            senders=org.GroupSenders(roles=("admin",),
                                                     members=(devices["ewa"].member_id,)))
        security = org.Group(org.new_id(), "Ochrona", members=(devices["jan"].member_id,),
                             senders=org.GroupSenders(members=(devices["ewa"].member_id,)))
        d = directory(org_key, certs.values(), groups=[everyone, ir, notices, security])
        d = org.parse_directory(d.to_json(), org_key.verify_key)
        return d, devices, certs, everyone, ir, notices, security

    def test_round_trip_keeps_groups(self, setup):
        d, *_, everyone, ir, notices, security = setup
        assert d.group(everyone.group_id) == everyone
        assert d.group(notices.group_id).senders.roles == ("admin",)

    def test_everyone_can_write_to_everyone(self, setup):
        d, devices, certs, everyone, *_ = setup
        for name in ("admin", "jan", "ewa"):
            assert d.check_group_sender(everyone.group_id, devices[name].box_b64, NOW) == certs[name]
        assert set(d.group_recipients(everyone.group_id, NOW)) == set(certs.values())

    def test_listed_group_without_senders(self, setup):
        d, devices, certs, _, ir, *_ = setup
        d.check_group_sender(ir.group_id, devices["jan"].box_b64, NOW)
        with pytest.raises(GroupPermissionError, match="brak uprawnień"):
            d.check_group_sender(ir.group_id, devices["ewa"].box_b64, NOW)
        assert set(d.group_recipients(ir.group_id, NOW)) == {certs["jan"], certs["admin"]}

    def test_senders_by_role_and_member(self, setup):
        d, devices, _, _, _, notices, _ = setup
        d.check_group_sender(notices.group_id, devices["admin"].box_b64, NOW)
        d.check_group_sender(notices.group_id, devices["ewa"].box_b64, NOW)
        with pytest.raises(GroupPermissionError):
            d.check_group_sender(notices.group_id, devices["jan"].box_b64, NOW)

    def test_sender_outside_the_group(self, setup):
        """D13: security may write to a group it is not part of."""
        d, devices, *_, security = setup
        d.check_group_sender(security.group_id, devices["ewa"].box_b64, NOW)
        with pytest.raises(GroupPermissionError):
            d.check_group_sender(security.group_id, devices["jan"].box_b64, NOW)

    def test_outsider_and_lapsed_sender(self, setup):
        d, devices, _, everyone, *_ = setup
        with pytest.raises(GroupPermissionError, match="aktywnym"):
            d.check_group_sender(everyone.group_id, PrivateKey.generate().public_key, NOW)
        late = NOW + YEAR + org.CERT_GRACE_PERIOD + 1
        with pytest.raises(GroupPermissionError):
            d.check_group_sender(everyone.group_id, devices["jan"].box_b64, late)
        assert d.group_recipients(everyone.group_id, late) == ()

    def test_one_recipient_per_device_key(self, org_key, team):
        """Audit 2026-12-07 #10: a renewed device whose old certificate is
        still in the directory gets one copy, under the newest certificate.
        Other devices of the same person (other keys) still get theirs."""
        devices, certs = team
        jan = devices["jan"]
        renewed = issue(org_key, jan, issued_at=NOW + DAY)
        laptop = issue(org_key, Device(member_id=jan.member_id), "Jan (laptop)")
        everyone = org.Group(org.new_id(), "Wszyscy", all_members=True)
        ir = org.Group(org.new_id(), "IR", members=(jan.member_id,))
        d = directory(org_key, [renewed, certs["jan"], laptop, certs["ewa"]],
                      groups=[everyone, ir])
        d = org.parse_directory(d.to_json(), org_key.verify_key)
        assert len(d.active_members(NOW + DAY)) == 4
        assert sorted(d.group_recipients(ir.group_id, NOW + DAY), key=lambda c: c.serial) == \
            sorted([renewed, laptop], key=lambda c: c.serial)
        assert set(d.group_recipients(everyone.group_id, NOW + DAY)) == \
            {renewed, laptop, certs["ewa"]}
        # Same issued_at: the higher serial wins, as in find_by_box_key.
        twin = issue(org_key, jan)
        d = directory(org_key, [certs["jan"], twin], groups=[ir])
        (only,) = d.group_recipients(ir.group_id, NOW)
        assert only == max(certs["jan"], twin, key=lambda c: c.serial)
        assert only == d.find_by_box_key(jan.sk.public_key)

    def test_newest_inactive_certificate_leaves_the_active_one(self, org_key, team):
        """Only active certificates compete: a newer one that is not valid
        yet does not hide the current one."""
        devices, certs = team
        jan = devices["jan"]
        newer = issue(org_key, jan, issued_at=NOW, not_before=NOW + 7 * DAY)
        ir = org.Group(org.new_id(), "IR", members=(jan.member_id,))
        d = directory(org_key, [certs["jan"], newer], groups=[ir])
        assert d.group_recipients(ir.group_id, NOW) == (certs["jan"],)
        assert d.group_recipients(ir.group_id, NOW + 8 * DAY) == \
            (max(certs["jan"], newer, key=lambda c: c.serial),)

    def test_unknown_group(self, setup):
        d, devices, *_ = setup
        with pytest.raises(GroupPermissionError, match="Nieznana"):
            d.check_group_sender(org.new_id(), devices["jan"].box_b64, NOW)
        with pytest.raises(GroupPermissionError):
            d.group_recipients(org.new_id(), NOW)

    @pytest.mark.parametrize("group", [
        {"name": "G", "all": True, "members": ["AAAAAAAAAAAAAAAAAAAAAA"]},
        {"name": "G", "all": False},
        {"name": "G", "members": []},
        {"name": "G", "members": ["AQEBAQEBAQEBAQEBAQEBAQ", "AAAAAAAAAAAAAAAAAAAAAA"]},
        {"name": "G", "all": True, "senders": {}},
        {"name": "G", "all": True, "senders": {"roles": ["owner"]}},
        {"name": "G", "all": True, "senders": {"roles": []}},
        {"name": "G", "all": True, "senders": {"groups": ["x"]}},
    ])
    def test_malformed_groups(self, org_key, group):
        data = json.loads(directory(org_key, []).to_json())
        data["groups"] = [{"group_id": b64url_encode(b"\1" * 16), **group}]
        with pytest.raises(InvalidOrgDocument):
            org.parse_directory(resign(org_key, data), org_key.verify_key)


# ─────────────────────────────────────────────────────────────────
# Updates and events
# ─────────────────────────────────────────────────────────────────

def kinds(update):
    return [e.kind for e in update.events]


class TestUpdates:

    def test_first_directory(self, org_key, team):
        d = directory(org_key, team[1].values())
        update = org.verify_update(None, d.to_json(), org_key.verify_key)
        assert update.changed and update.directory == d
        assert kinds(update) == [org.EventKind.MEMBER_ADDED] * 3

    def test_same_version_same_content(self, org_key, team):
        d = directory(org_key, team[1].values())
        update = org.verify_update(d, d.to_json(), org_key.verify_key)
        assert not update.changed and update.events == ()

    def test_same_version_other_content(self, org_key, team):
        d1 = directory(org_key, team[1].values())
        d2 = directory(org_key, [], version=1)
        with pytest.raises(DirectoryConflict):
            org.verify_update(d1, d2.to_json(), org_key.verify_key)

    def test_rollback(self, org_key, team):
        old = directory(org_key, team[1].values(), version=1)
        new = directory(org_key, team[1].values(), version=2)
        with pytest.raises(DirectoryRollback) as info:
            org.verify_update(new, old.to_json(), org_key.verify_key)
        assert (info.value.known_version, info.value.received_version) == (2, 1)

    def test_revoked_certificate_cannot_return(self, org_key, team):
        certs = team[1]
        v1 = directory(org_key, [certs["admin"]], version=1,
                       revoked=[org.Revocation(certs["jan"].serial, NOW, "lost_device")])
        v2 = directory(org_key, [certs["admin"], certs["jan"]], version=2)
        with pytest.raises(DirectoryConflict, match="przywraca"):
            org.verify_update(v1, v2.to_json(), org_key.verify_key)

    def test_other_organisation(self, org_key, team):
        other = org.generate_org_key()
        with pytest.raises(OrgVerificationError):
            org.verify_update(directory(org_key, []), directory(other, [], version=2).to_json(),
                              other.verify_key)

    def test_events(self, org_key, team):
        devices, certs = team
        g_all = org.Group(org.new_id(), "Wszyscy", all_members=True)
        g_ir = org.Group(org.new_id(), "IR", members=(devices["jan"].member_id,))
        v1 = directory(org_key, certs.values(), groups=[g_all, g_ir])

        jan_renewed = issue(org_key, devices["jan"], "Jan K.", "admin", issued_at=NOW + DAY,
                            title="Dyżurny SCADA")
        ewa_new_device = issue(org_key, Device(member_id=devices["ewa"].member_id), "Ewa Lis",
                               issued_at=NOW + DAY)
        piotr = issue(org_key, Device(), "Piotr", issued_at=NOW + DAY)
        g_new = org.Group(org.new_id(), "Nowa", all_members=True)
        v2 = directory(
            org_key, [jan_renewed, ewa_new_device, piotr], version=2, org_name="Nowa nazwa",
            policy=org.Policy(False),
            revoked=[org.Revocation(certs["ewa"].serial, NOW + DAY, "device_replaced"),
                     org.Revocation(certs["admin"].serial, NOW + DAY, "left_organization")],
            groups=[replace(g_ir, name="Zespół IR"), g_new],
        )
        update = org.verify_update(v1, v2.to_json(), org_key.verify_key)
        events = {(e.kind, e.member_id, e.serial, e.group_id) for e in update.events}
        K = org.EventKind
        jan, ewa, admin = devices["jan"].member_id, devices["ewa"].member_id, devices["admin"].member_id
        expected = {
            (K.CERT_RENEWED, jan, jan_renewed.serial, None),
            (K.NAME_CHANGED, jan, jan_renewed.serial, None),
            (K.ROLE_CHANGED, jan, jan_renewed.serial, None),
            (K.KEY_ADDED, ewa, ewa_new_device.serial, None),
            (K.MEMBER_ADDED, piotr.member_id, piotr.serial, None),
            (K.CERT_REVOKED, ewa, certs["ewa"].serial, None),
            (K.CERT_REVOKED, admin, certs["admin"].serial, None),
            (K.CERT_REMOVED, jan, certs["jan"].serial, None),
            (K.MEMBER_REMOVED, admin, None, None),
            (K.GROUP_REMOVED, None, None, g_all.group_id),
            (K.GROUP_CHANGED, None, None, g_ir.group_id),
            (K.GROUP_ADDED, None, None, g_new.group_id),
            (K.POLICY_CHANGED, None, None, None),
            (K.ORG_NAME_CHANGED, None, None, None),
        }
        assert events == expected
        assert len(update.events) == len(expected)
        assert K.TITLE_CHANGED not in kinds(update)
        # Fixed order: the same input always gives the same list.
        assert org.diff_directories(v1, v2) == update.events

    def test_two_certificates_for_a_new_member(self, org_key):
        member_id = org.new_id()
        a, b = issue(org_key, Device(member_id)), issue(org_key, Device(member_id))
        update = org.verify_update(None, directory(org_key, [a, b]).to_json(), org_key.verify_key)
        assert sorted(e.kind.value for e in update.events) == ["key_added", "member_added"]


# ─────────────────────────────────────────────────────────────────
# Enrolment
# ─────────────────────────────────────────────────────────────────

@pytest.fixture
def invite(org_key):
    admin = PrivateKey.generate()
    inv = qr_payload.Invite(org_name="Ciepłownia", org_key=bytes(org_key.verify_key),
                            admin_key=bytes(admin.public_key), relay_url=RELAY,
                            token=org.new_id(), expires=NOW + 72 * 3600)
    return inv, admin


class TestJoinRequest:

    def test_round_trip_and_confirmation_code(self, invite):
        inv, admin = invite
        jan = Device()
        wire = org.create_join_request(jan.sk, inv, "Jan Kowalski", now=NOW)
        assert org.is_join_request(wire)
        req = org.open_join_request(admin, wire, org_id_value=inv.org_id, now=NOW)
        assert req.is_join and req.token == inv.token and req.serial is None
        assert req.box_key == bytes(jan.sk.public_key)
        assert req.box_key_b64 == jan.box_b64
        assert req.sign_key == bytes(jan.sign.verify_key)
        assert req.name == "Jan Kowalski" and req.created_at == NOW
        # The new member computes the same code from what it knows.
        mine = org.confirmation_code(jan.sk, org_id_value=inv.org_id, token=inv.token,
                                     admin_key=inv.admin_key)
        assert req.confirmation_code == mine
        assert len(mine) == 7 and mine[3] == "-" and mine.replace("-", "").isdigit()

    def test_interceptor_gets_another_code(self, invite):
        inv, admin = invite
        a = org.open_join_request(admin, org.create_join_request(Device().sk, inv, "A", now=NOW),
                                  org_id_value=inv.org_id, now=NOW)
        b = org.open_join_request(admin, org.create_join_request(Device().sk, inv, "B", now=NOW),
                                  org_id_value=inv.org_id, now=NOW)
        assert a.confirmation_code != b.confirmation_code

    def test_code_needs_the_device_secret(self, invite):
        # Everything public about the request (invitation, both public keys)
        # is not enough: the code also covers the device-administrator shared
        # key, so an attacker cannot search for keys with the victim's code.
        inv, admin = invite
        jan = Device()
        code = org.confirmation_code(jan.sk, org_id_value=inv.org_id, token=inv.token,
                                     admin_key=inv.admin_key)
        public_only = hashlib.sha256(
            b"nullgis:org-enroll:confirmation-code:v2" + b64url_decode(inv.org_id, 32)
            + inv.token + bytes(jan.sk.public_key) + bytes(jan.sign.verify_key)).digest()
        number = int.from_bytes(public_only[:8], "big") % 1_000_000
        assert code.replace("-", "") != f"{number:06d}"
        # Another administrator key gives another code for the same device.
        other = org.confirmation_code(jan.sk, org_id_value=inv.org_id, token=inv.token,
                                      admin_key=PrivateKey.generate().public_key)
        assert other != code

    def test_only_the_admin_can_open(self, invite):
        inv, _ = invite
        wire = org.create_join_request(Device().sk, inv, "Jan", now=NOW)
        with pytest.raises(OrgVerificationError, match="odszyfrować"):
            org.open_join_request(PrivateKey.generate(), wire, org_id_value=inv.org_id, now=NOW)

    def test_wrong_organisation(self, invite):
        inv, admin = invite
        wire = org.create_join_request(Device().sk, inv, "Jan", now=NOW)
        with pytest.raises(OrgVerificationError, match="innej organizacji"):
            org.open_join_request(admin, wire, now=NOW,
                                  org_id_value=org.org_id(org.generate_org_key().verify_key))

    def test_future_request(self, invite):
        inv, admin = invite
        wire = org.create_join_request(Device().sk, inv, "Jan", now=NOW + 3600)
        with pytest.raises(OrgVerificationError, match="przyszłości"):
            org.open_join_request(admin, wire, org_id_value=inv.org_id, now=NOW)

    def _reseal(self, inv, data, signer):
        body = {k: v for k, v in data.items() if k != "sig"}
        signed = org.canonical_json(org._sign(signer, org.CONTEXT_ENROLL, body))
        from nacl.public import PublicKey, SealedBox
        sealed = SealedBox(PublicKey(inv.admin_key)).encrypt(signed)
        return base64.b64encode(b"NGR1\x01" + sealed).decode()

    def _plain(self, admin, wire):
        from nacl.public import SealedBox
        return json.loads(SealedBox(admin).decrypt(base64.b64decode(wire)[5:]))

    def test_someone_elses_box_key_is_refused(self, invite):
        """A request may not claim an X25519 key its sender does not hold."""
        inv, admin = invite
        mallory, victim = Device(), Device()
        data = self._plain(admin, org.create_join_request(mallory.sk, inv, "M", now=NOW))
        data["box_key"] = b64url_encode(bytes(victim.sk.public_key))
        wire = self._reseal(inv, data, mallory.sign)
        with pytest.raises(OrgVerificationError, match="posiadania"):
            org.open_join_request(admin, wire, org_id_value=inv.org_id, now=NOW)

    def test_bad_signature(self, invite):
        inv, admin = invite
        jan = Device()
        data = self._plain(admin, org.create_join_request(jan.sk, inv, "Jan", now=NOW))
        data["name"] = "Prezes"
        wire = self._reseal(inv, data, SigningKey.generate())
        with pytest.raises(OrgVerificationError, match="Podpis"):
            org.open_join_request(admin, wire, org_id_value=inv.org_id, now=NOW)

    def test_renewal_body_is_not_a_join_request(self, invite):
        inv, admin = invite
        data = self._plain(admin, org.create_join_request(Device().sk, inv, "Jan", now=NOW))
        data["kind"] = "renew"
        with pytest.raises(InvalidOrgDocument):
            org.open_join_request(admin, self._reseal(inv, data, SigningKey.generate()),
                                  org_id_value=inv.org_id, now=NOW)

    @pytest.mark.parametrize("wire", ["", "not base64!", base64.b64encode(b"NGM1\x03xx").decode(),
                                      base64.b64encode(b"NGR1").decode(), None])
    def test_not_a_request(self, invite, wire):
        inv, admin = invite
        with pytest.raises(InvalidOrgDocument):
            org.open_join_request(admin, wire, org_id_value=inv.org_id, now=NOW)

    @pytest.mark.parametrize("body", [
        b'{"a":' + b"1" * 5000 + b"}",
        b'{"a":' + b"[" * 2000 + b"]" * 2000 + b"}",
        b'{"a":' + b"[" * 4000 + b"]" * 4000 + b"}",
        b"\xff",
    ], ids=["big-int", "nested-2000", "nested-4000", "not-utf8"])
    def test_crafted_body_is_invalid_not_a_crash(self, invite, body):
        """Audit 2026-12-07 #3: any guest could stop the admin's mailbox with
        a sealed body that json.loads refuses with a plain ValueError."""
        from nacl.public import PublicKey, SealedBox
        inv, admin = invite
        sealed = SealedBox(PublicKey(inv.admin_key)).encrypt(body)
        wire = base64.b64encode(b"NGR1\x01" + sealed).decode()
        assert org.is_join_request(wire)
        with pytest.raises(InvalidOrgDocument):
            org.open_join_request(admin, wire, org_id_value=inv.org_id, now=NOW)

    def test_newer_request_format(self, invite):
        inv, admin = invite
        wire = base64.b64encode(b"NGR1\x02" + b"\0" * 64).decode()
        with pytest.raises(UnsupportedOrgDocument):
            org.open_join_request(admin, wire, org_id_value=inv.org_id, now=NOW)

    def test_is_join_request(self):
        a, b = PrivateKey.generate(), PrivateKey.generate()
        msg = _seal(a, b.public_key, "hi").ciphertext
        assert not org.is_join_request(msg)
        assert not org.is_join_request("")
        assert not org.is_join_request(None)



class TestRenewal:

    def test_round_trip(self, org_key, invite):
        inv, admin = invite
        jan = Device()
        cert = issue(org_key, jan)
        body = org.create_renewal_request(jan.sk, cert, admin.public_key, now=NOW)
        req = org.parse_renewal_request(admin, body, org_id_value=cert.org_id,
                                        sender_box_key=jan.box_b64, now=NOW)
        assert not req.is_join and req.serial == cert.serial and req.token is None
        assert req.confirmation_code is None
        assert req.name == cert.name

    def test_sender_must_match(self, org_key, invite):
        inv, admin = invite
        jan = Device()
        body = org.create_renewal_request(jan.sk, issue(org_key, jan), admin.public_key, now=NOW)
        with pytest.raises(OrgVerificationError, match="inny klucz"):
            org.parse_renewal_request(admin, body, org_id_value=org.org_id(org_key.verify_key),
                                      sender_box_key=PrivateKey.generate().public_key, now=NOW)

    def test_proof_is_bound_to_the_admin(self, org_key, invite):
        _, admin = invite
        jan = Device()
        body = org.create_renewal_request(jan.sk, issue(org_key, jan), admin.public_key, now=NOW)
        with pytest.raises(OrgVerificationError, match="posiadania"):
            org.parse_renewal_request(PrivateKey.generate(), body,
                                      org_id_value=org.org_id(org_key.verify_key),
                                      sender_box_key=jan.box_b64, now=NOW)


    @pytest.mark.parametrize("body", [
        '{"a":' + "1" * 5000 + "}", b'{"a":' + b"1" * 5000 + b"}",
        '{"a":' + "[" * 2000 + "]" * 2000 + "}", "\ud800", b"\xff", None,
    ], ids=["big-int", "big-int-bytes", "nested-2000", "lone-surrogate", "not-utf8", "none"])
    def test_malformed_body_is_invalid(self, invite, body):
        _, admin = invite
        with pytest.raises(InvalidOrgDocument):
            org.parse_renewal_request(admin, body, org_id_value="x",
                                      sender_box_key=Device().box_b64, now=NOW)


class TestDirectoryChanged:

    def test_round_trip(self, org_key):
        oid = org.org_id(org_key.verify_key)
        assert org.parse_directory_changed(org.directory_changed_body(oid, 42)) == (oid, 42)

    @pytest.mark.parametrize("body", ['{"v":1}', '{"org_id":"x","v":1,"version":1}', "[]"])
    def test_malformed(self, body):
        with pytest.raises(InvalidOrgDocument):
            org.parse_directory_changed(body)


# ─────────────────────────────────────────────────────────────────
# Message types
# ─────────────────────────────────────────────────────────────────

class TestMessageTypes:

    def test_values(self):
        assert MessageType.ORG_CERTIFICATE == 4
        assert MessageType.ORG_DIRECTORY_CHANGED == 5
        assert MessageType.ORG_RENEWAL_REQUEST == 6

    def test_certificate_travels_in_an_envelope(self, org_key):
        admin, jan = PrivateKey.generate(), Device()
        cert = issue(org_key, jan)
        ct = _seal(admin, jan.sk.public_key, cert.to_json(),
                           type=MessageType.ORG_CERTIFICATE).ciphertext
        msg = envelope.open_envelope(jan.sk, admin.public_key, ct,
                                     allowed_types=(MessageType.ORG_CERTIFICATE,))
        assert org.parse_certificate(msg.text, org_key.verify_key) == cert


# ─────────────────────────────────────────────────────────────────
# Test vectors
# ─────────────────────────────────────────────────────────────────

class TestVectors:

    @pytest.fixture(scope="class")
    def stored(self):
        path = Path(__file__).parent / "vectors" / "org-v2.json"
        return json.loads(path.read_text(encoding="utf-8"))

    def test_deterministic_values_match(self, stored):
        built = vectors.build()
        for key, value in built.items():
            assert stored[key] == value, key

    def test_stored_documents_verify(self, stored):
        key = stored["org_key"]
        d = org.parse_directory(stored["directory"], key)
        assert d.digest.hex() == stored["directory_sha256"]
        assert d.org_id == stored["org_id"]
        org.parse_certificate(stored["member_certificate"], key)
        inv = qr_payload.parse_invite_code(stored["invite_code"])
        assert qr_payload.parse(stored["invite_payload"]) == inv
        assert inv.org_fingerprint == stored["org_fingerprint"]

    def test_stored_join_request_opens(self, stored):
        admin = PrivateKey(base64.b64decode(stored["admin_x25519_private_key"]))
        req = org.open_join_request(admin, stored["join_request"]["wire"],
                                    org_id_value=stored["org_id"], now=stored["now"])
        assert req.name == stored["join_request"]["name"]
        assert req.confirmation_code == stored["confirmation_code"]
        assert signing.encode_verify_key(signing.decode_verify_key(stored["member_signing_key"])) \
            == base64.b64encode(req.sign_key).decode()

    def test_negative_vectors_are_invalid(self, stored):
        """Since 0.18.0 (audit 2026-12-07 #3): malformed, not a crash."""
        key = stored["org_key"]
        with pytest.raises(InvalidOrgDocument):
            org.parse_certificate(stored["invalid"]["certificate_big_integer"], key)
        with pytest.raises(InvalidOrgDocument):
            org.parse_directory(stored["invalid"]["directory_big_integer"], key)
        admin = PrivateKey(base64.b64decode(stored["admin_x25519_private_key"]))
        wire = stored["invalid_join_request"]["wire"]
        assert org.is_join_request(wire)
        with pytest.raises(InvalidOrgDocument):
            org.open_join_request(admin, wire, org_id_value=stored["org_id"], now=stored["now"])


# ─────────────────────────────────────────────────────────────────
# Invitation QR payload
# ─────────────────────────────────────────────────────────────────

class TestInvitePayload:

    def test_round_trip(self, invite):
        inv, _ = invite
        text = qr_payload.invite_payload(inv)
        assert text.isascii()
        assert qr_payload.parse(text) == inv
        assert json.loads(text)["type"] == "invite"
        assert inv.admin_key_b64 == base64.b64encode(inv.admin_key).decode()

    def test_text_code(self, invite):
        inv, _ = invite
        code = qr_payload.invite_code(inv)
        assert set(code) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567-")
        assert all(len(g) <= 4 for g in code.split("-"))
        assert qr_payload.parse_invite_code(code) == inv
        mangled = "\n".join(code.lower()[i:i + 30] for i in range(0, len(code), 30))
        assert qr_payload.parse_invite_code("  " + mangled + "\n") == inv
        assert qr_payload.parse_invite_code(qr_payload.invite_payload(inv)) == inv

    def test_payload_is_short(self, invite):
        assert len(qr_payload.invite_payload(invite[0])) < 400

    def test_expiry_and_org_id(self, invite, org_key):
        inv, _ = invite
        assert not inv.is_expired(inv.expires) and inv.is_expired(inv.expires + 1)
        assert inv.org_id == org.org_id(org_key.verify_key)
        assert inv.org_fingerprint == org.org_fingerprint(org_key.verify_key)

    @pytest.mark.parametrize("change", [
        {"org": ""}, {"org": "x" * 201}, {"org_key": "AAAA"}, {"admin_key": None},
        {"relay_url": ""}, {"relay_url": "https://a:b@x"}, {"token": "AAAA"},
        {"expires": 0}, {"expires": "1"}, {"expires": True},
    ])
    def test_malformed(self, invite, change):
        data = json.loads(qr_payload.invite_payload(invite[0]))
        data.update(change)
        with pytest.raises(InvalidQrPayload):
            qr_payload.parse(json.dumps(data))

    @pytest.mark.parametrize("text", ["", "PMRH-1111", "{}", "ł", None])
    def test_not_an_invite_code(self, text):
        with pytest.raises(InvalidQrPayload):
            qr_payload.parse_invite_code(text)

    def test_contact_is_not_an_invite(self):
        key = base64.b64encode(bytes(PrivateKey.generate().public_key)).decode()
        with pytest.raises(InvalidQrPayload):
            qr_payload.parse_invite_code(qr_payload.contact_payload(key))

    def test_builder_refuses_bad_values(self, invite):
        with pytest.raises(InvalidQrPayload):
            qr_payload.invite_payload(replace(invite[0], token=b"x"))
        with pytest.raises(InvalidQrPayload):
            qr_payload.invite_payload(replace(invite[0], relay_url=""))
