"""Regression tests for additive, per-check evidence; never infer live OAuth."""
import copy
import json
import unittest
from pathlib import Path
from unittest.mock import Mock
import preflight
import discover

class IndividualChecksTests(unittest.TestCase):
    def setUp(self):
        self.cfg=json.loads(Path("examples/valid.json").read_text())
    def out(self, cfg=None, *, complete=True):
        cfg=self.cfg if cfg is None else cfg
        return preflight.report(cfg,preflight.check(cfg),strict=True,metadata_complete=complete)
    def evidence(self, key, status, reason=None):
        s=self.out()["evidence"][key]
        self.assertEqual(s["status"],status)
        if reason is not None:self.assertEqual(s["reason"],reason)
    def test_valid_metadata_is_not_oauth(self):
        self.evidence("pkce_s256_advertisement","PASS","PKCE_S256_ADVERTISED_ONLY")
        self.evidence("oauth_end_to_end","UNVERIFIED")
        self.assertEqual(self.out()["status"],"pass")
    def test_pkce_missing_blocks_legacy_but_is_unverified(self):
        self.cfg["authorization_server_metadata"].pop("code_challenge_methods_supported")
        self.evidence("pkce_s256_advertisement","UNVERIFIED","PKCE_ADVERTISEMENT_MISSING")
        self.assertEqual(self.out()["status"],"fail")
    def test_explicit_pkce_gap_and_bad_shape(self):
        for val,reason in [(["plain"],"PKCE_S256_NOT_ADVERTISED"),([],"PKCE_S256_NOT_ADVERTISED"),(None,"PKCE_ADVERTISEMENT_INVALID"),("S256","PKCE_ADVERTISEMENT_INVALID")]:
            with self.subTest(val=val):
                self.cfg["authorization_server_metadata"]["code_challenge_methods_supported"]=val
                self.evidence("pkce_s256_advertisement","FAIL",reason)
    def test_callback_exact_or_absent(self):
        self.cfg.update(redirect_uri="https://example.test/cb", registered_redirect_uris=["https://example.test/cb"])
        self.evidence("redirect_registration","PASS","SUPPLIED_REDIRECT_MATCH_ONLY")
        self.cfg.pop("redirect_uri");self.cfg.pop("registered_redirect_uris")
        self.evidence("redirect_registration","UNVERIFIED","REDIRECT_OBSERVATION_MISSING")
        self.assertEqual(self.out()["status"],"pass")
    def test_callback_partial_legacy_failure(self):
        self.cfg.pop("registered_redirect_uris",None)
        self.cfg["redirect_uri"]="https://example.test/cb"
        self.evidence("redirect_registration","UNVERIFIED","REDIRECT_OBSERVATION_INCOMPLETE")
        self.assertEqual(self.out()["status"],"fail")
    def test_partial_callback_with_invalid_provided_field(self):
        self.cfg.pop("registered_redirect_uris",None)
        self.cfg["redirect_uri"]="http://secret.test/cb"
        self.evidence("redirect_registration","FAIL","REDIRECT_URL")
        self.cfg.pop("redirect_uri")
        self.cfg["registered_redirect_uris"]=["http://secret.test/cb"]
        self.evidence("redirect_registration","FAIL","REDIRECT_LIST")
        self.assertNotIn("secret.test",json.dumps(self.out()))
    def test_callback_invalid_or_mismatch(self):
        for uri,regs,reason in [("http://secret.test/cb",["http://secret.test/cb"],"REDIRECT_URL"),("https://secret.test/cb","https://secret.test/cb","REDIRECT_LIST"),("https://secret.test/cb",["https://secret.test/cb/"],"REDIRECT_MISMATCH")]:
            self.cfg.update(redirect_uri=uri,registered_redirect_uris=regs)
            self.evidence("redirect_registration","FAIL",reason)
            self.assertNotIn("secret.test",json.dumps(self.out()))
    def test_unavailable_metadata_does_not_claim_check(self):
        result=self.out(complete=False)["evidence"]
        for key in ("pkce_s256_advertisement","redirect_registration"):
            self.assertEqual(result[key]["status"],"UNVERIFIED")
        del self.cfg["protected_resource_metadata"]
        for key in ("pkce_s256_advertisement","redirect_registration"):
            self.evidence(key,"UNVERIFIED")
    def test_request_and_audience_independent(self):
        for obs,request,audience,overall in [
            ({"expected_resource":"r1","requested_resource":"r1"},"PASS","UNVERIFIED","UNVERIFIED"),
            ({"expected_resource":"r1","audiences":["r1"]},"UNVERIFIED","PASS","UNVERIFIED"),
            ({"expected_resource":"r1","requested_resource":"r2","audiences":["r1"]},"FAIL","PASS","FAIL"),
            ({"expected_resource":"r1","requested_resource":"r1","audiences":[]},"PASS","FAIL","FAIL"),
            ({"requested_resource":"r1","audiences":["r1"]},"UNVERIFIED","UNVERIFIED","UNVERIFIED"),
            ({"expected_resource":"r1","requested_resource":"r1","audiences":["r1"]},"PASS","PASS","PASS"),
            ({"expected_resource":"r1","requested_resource":"r2","audiences":["r2"]},"FAIL","FAIL","FAIL"),
        ]:
            with self.subTest(obs=obs):
                self.cfg["resource_binding_observation"]=obs
                self.evidence("request_resource_binding",request)
                self.evidence("audience_resource_binding",audience)
                self.evidence("resource_binding",overall)
                self.evidence("oauth_end_to_end","UNVERIFIED")
    def test_bad_binding_fails_closed_no_secret_echo(self):
        self.cfg["resource_binding_observation"]={"expected_resource":"r1","requested_resource":"r1","audiences":["SECRET"]}
        self.evidence("resource_binding","FAIL","BINDING_OBSERVATION_INVALID")
        self.evidence("request_resource_binding","UNVERIFIED","BINDING_OBSERVATION_INVALID")
        self.evidence("audience_resource_binding","UNVERIFIED","BINDING_OBSERVATION_INVALID")
        self.assertNotIn("SECRET",json.dumps(self.out()))
    def test_discovery_only_evidence(self):
        prm=copy.deepcopy(self.cfg["protected_resource_metadata"])
        asm=copy.deepcopy(self.cfg["authorization_server_metadata"])
        code,report=discover.collect(self.cfg["resource"],self.cfg["issuer"],fetch=Mock(side_effect=[(200,prm),(200,asm)]))
        self.assertEqual(code,0)
        self.assertEqual(report["evidence"]["pkce_s256_advertisement"]["status"],"PASS")
        for key in ("redirect_registration","request_resource_binding","audience_resource_binding","oauth_end_to_end"):
            self.assertEqual(report["evidence"][key]["status"],"UNVERIFIED")
if __name__=="__main__": unittest.main()
