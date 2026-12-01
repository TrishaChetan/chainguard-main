"""Property-based tests: a signed request cannot be altered, re-targeted or replayed."""

from pathlib import Path
import tempfile
from unittest import TestCase

from eth_account import Account
from hypothesis import given, settings, strategies as st

from backend.core.authorization.authentication import AuthenticationError, RequestVerifier, sign_request

NOW = 1_800_000_000
DOMAIN = "chainguard:31337:0x" + "ab" * 20
PROFILE = settings(max_examples=150, deadline=None)

payload_values = st.one_of(st.none(), st.booleans(), st.integers(-10**12, 10**12), st.text(max_size=16))
payloads = st.dictionaries(st.text(min_size=1, max_size=10), payload_values, max_size=6)
actors = st.sampled_from(["Agent_A", "Agent_B", "Agent_C", "ROOT_AUTHORIZER"])
operations = st.sampled_from(["evaluate", "delegate", "revoke", "grant"])


class SignedRequestProperties(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.accounts = {name: Account.create() for name in ("Agent_A", "Agent_B", "Agent_C", "ROOT_AUTHORIZER")}

    def verifier(self, folder):
        return RequestVerifier(DOMAIN, lambda actor: self.accounts[actor].address,
                               Path(folder) / "nonces.json", clock=lambda: NOW)

    def sign(self, actor, operation, payload, **kwargs):
        return sign_request(self.accounts[actor], DOMAIN, actor, operation, payload, now=NOW, **kwargs)

    @PROFILE
    @given(actors, operations, payloads)
    def test_genuine_request_verifies_exactly_once(self, actor, operation, payload):
        with tempfile.TemporaryDirectory() as folder:
            verifier = self.verifier(folder)
            envelope = self.sign(actor, operation, payload)
            self.assertEqual(verifier.authenticate(envelope, operation, payload, actor).actor, actor)
            with self.assertRaisesRegex(AuthenticationError, "REPLAYED"):
                verifier.authenticate(envelope, operation, payload, actor)

    @PROFILE
    @given(actors, operations, payloads, st.data())
    def test_changing_any_envelope_field_is_rejected(self, actor, operation, payload, data):
        envelope = self.sign(actor, operation, payload)
        field = data.draw(st.sampled_from(sorted(envelope)))
        replacement = data.draw(st.one_of(st.text(max_size=70), st.integers(0, 2**40),
                                          st.just("0x" + "00" * 65), st.none()))
        if replacement == envelope[field]:
            return
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(AuthenticationError):
                self.verifier(folder).authenticate({**envelope, field: replacement}, operation, payload, actor)

    @PROFILE
    @given(actors, operations, payloads, payloads)
    def test_signature_does_not_transfer_to_another_payload(self, actor, operation, payload, other):
        if other == payload:
            return
        envelope = self.sign(actor, operation, payload)
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(AuthenticationError, "BINDING_MISMATCH"):
                self.verifier(folder).authenticate(envelope, operation, other, actor)

    @PROFILE
    @given(actors, actors, operations, operations, payloads)
    def test_signature_does_not_transfer_to_another_actor_or_operation(self, actor, other_actor,
                                                                      operation, other_operation, payload):
        if (actor, operation) == (other_actor, other_operation):
            return
        envelope = self.sign(actor, operation, payload)
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(AuthenticationError):
                self.verifier(folder).authenticate(envelope, other_operation, payload, other_actor)

    @PROFILE
    @given(actors, payloads)
    def test_one_identity_cannot_sign_for_another(self, actor, payload):
        impostor = next(name for name in self.accounts if name != actor)
        envelope = sign_request(self.accounts[impostor], DOMAIN, actor, "evaluate", payload, now=NOW)
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(AuthenticationError, "INVALID_IDENTITY_SIGNATURE"):
                self.verifier(folder).authenticate(envelope, "evaluate", payload, actor)

    @PROFILE
    @given(st.integers(-10_000, 10_000), st.integers(1, 1_000))
    def test_time_window_is_enforced(self, skew, ttl):
        envelope = self.sign("Agent_A", "evaluate", {}, ttl=ttl)
        with tempfile.TemporaryDirectory() as folder:
            verifier = RequestVerifier(DOMAIN, lambda actor: self.accounts[actor].address,
                                       Path(folder) / "nonces.json", clock=lambda: NOW + skew)
            fresh = -5 <= skew < ttl and ttl <= 300
            if fresh:
                verifier.authenticate(envelope, "evaluate", {}, "Agent_A")
            else:
                with self.assertRaises(AuthenticationError):
                    verifier.authenticate(envelope, "evaluate", {}, "Agent_A")
