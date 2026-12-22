import base64
import hashlib
import io
import json
from pathlib import Path
import stat
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

import ai_indicators as ai
import care
import security_review
import skill_preflight as sp


class SignedReports(unittest.TestCase):
    """Synthetic fixtures. The opt-in Mac live test verifies the actual publisher signature."""
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.state = self.home/"state"
        self.state.mkdir()
        self.now = int(time.time())
        self.urls = []
        self.file = self.state/ai.FILE
        self.verified = set()
        def authenticate(raw, signature):
            if (raw, signature) not in self.verified:
                raise ValueError
        mock = patch.object(ai, "authenticate", side_effect=authenticate)
        mock.start()
        self.addCleanup(mock.stop)
        self.serve()

    def serve(self, version=107, age=60, lifetime=3*86400, label=b"Test file", wildcard=False, **overrides):
        def stamp(value):
            return ai.stamp(value).replace("+00:00", "Z")
        details = dict(verdict="known_bad", artifact_sha256=hashlib.sha256(label).hexdigest())
        def package(kind, name):
            return dict(package=dict(ecosystem=kind, name=name), versions=["1.2.3"])
        affected = [package("npm","@testing/notes"), package("pypi","example-journal"),
                    package("gh","example/fixture")]
        if wildcard:
            affected += [dict(package("npm", name), versions=["*"]) for name in ("@testing/notes", "example-tool")]
        records = [dict(database_specific=details, affected=affected),
                   dict(database_specific=dict(verdict="vulnerable"), affected=[package("npm","other")])]
        feed = dict(feed_version="3.1.0", version=version, generated_at=stamp(self.now-age),
                    expires=stamp(self.now-age+lifetime), key_id=ai.KEY, license="CC-BY-4.0",
                    vulnerabilities=records, record_count=2, known_bad_count=1)
        feed.update(overrides)
        self.raw = json.dumps(feed).encode()
        tag = bytes([len(self.verified)+1])*64
        self.verified.add((self.raw, tag))
        self.meta = dict(algorithm="Ed25519", key_id=ai.KEY, sha256=hashlib.sha256(self.raw).hexdigest(),
                         signature_b64=base64.b64encode(tag).decode())

    def download(self, url, limit, origin):
        self.urls.append(url)
        self.assertEqual(origin,ai.ORIGIN)
        self.assertIn(url,(ai.FEED,ai.FEED+".sig"))
        data = self.raw if url == ai.FEED else json.dumps(self.meta).encode()
        self.assertLessEqual(len(data),limit)
        return data, "", ""

    def load(self, force=False):
        return ai.refresh(self.state, self.download, force)

    def test_cache_private_reverified_and_signature_only_on_no_change(self):
        self.assertEqual(self.load().status()["count"],1)
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode),0o600)
        self.assertEqual(self.load().version,107)
        self.assertEqual(self.urls,[ai.FEED+".sig",ai.FEED])
        self.assertEqual(self.load(True).version,107)
        self.assertEqual(self.urls,[ai.FEED+".sig",ai.FEED,ai.FEED+".sig"])
        with patch.object(ai.time,"time",return_value=self.now+22000):
            self.assertEqual(ai.cached(self.state).status()["status"],"retry")
            self.assertEqual(self.load().status()["status"],"current")
            self.assertEqual(len(self.urls),4)
        self.file.write_bytes(self.file.read_bytes()+b" ")
        self.assertIsNone(ai.cached(self.state))
        self.assertEqual(self.load().version,107)
        self.file.unlink()
        other = self.home/"other"
        other.write_bytes(b"Keep")
        self.file.symlink_to(other)
        self.assertIsNone(ai.cached(self.state))
        self.assertIsNotNone(self.load())
        self.assertEqual(other.read_bytes(),b"Keep")

    def test_expiry_wrong_publisher_rollback_and_bad_data_cannot_replace_a_good_receipt(self):
        self.serve(version=108)
        self.assertEqual(self.load().version,108)
        saved = self.file.read_bytes()
        for values in [dict(version=107),dict(version=108,label=b"changed"),dict(version=109,age=120),
                       dict(age=-500),dict(lifetime=15),dict(lifetime=30*86400),dict(record_count=4),
                       dict(known_bad_count=2),dict(license="unknown"),dict(feed_version="4.0.0"),
                       dict(key_id="other"),dict(vulnerabilities=None)]:
            self.serve(**values)
            self.assertIsNone(self.load(True))
            self.assertEqual(self.file.read_bytes(),saved)
        for key, value in [("key_id","other"), ("algorithm","Unknown"), ("sha256","0"*64),
                           ("signature_b64","!"), ("signature_b64",base64.b64encode(b"x"*64).decode())]:
            self.serve(version=109)
            self.meta[key]=value
            self.assertIsNone(self.load(True))
            self.assertEqual(self.file.read_bytes(),saved)
        with patch.object(sp, "fetch", side_effect=OSError("offline")):
            outcome = care.dispatch({"op":"indicatorRefresh","force":True},self.state)
        self.assertEqual((outcome["status"],outcome["delay"],outcome["version"]),("retry",900,108))
        self.assertEqual(self.file.read_bytes(),saved)
        with patch.object(ai.time,"time",return_value=self.now+4*86400):
            self.assertTrue(ai.cached(self.state).status()["expired"])
            self.assertIsNone(self.load())
        self.serve(version=109)
        self.assertEqual(self.load(True).version,109)

    def test_no_offsite_redirects_for_signed_source(self):
        with patch.object(sp,"PublicConnection") as connection:
            response = connection.return_value.getresponse.return_value
            response.status=302
            response.getheader.return_value="https://another.example/feed.json"
            with self.assertRaisesRegex(sp.Incomplete,"unexpected_rule_source"):
                sp.fetch(ai.FEED,ai.LIMIT,origin=ai.ORIGIN)
            connection.assert_called_once()

    def test_literal_matches_only_and_no_raw_values_in_results(self):
        intel = self.load()
        for text in ["npx @testing/notes@1.2.3","example_journal==1.2.3",
                     "Review @testing/notes@1.2.3.", "Review **@testing/notes@1.2.3**.",
                     "Review *example-journal==1.2.3*.", "See example_journal==1.2.3.",
                     "EXAMPLE.Journal==1.2.3", '{"dependencies":{"@testing/notes":"1.2.3"}}',
                     r'{"mcpServers":{"test":{"command":"demo","args":["@testing/notes\u00401.2.3"]}}}']:
            result = set()
            sp.check_text(text.encode(),sp.bundled_minimum(),result,"settings.json" if text.startswith("{") else "doc.md",intel=intel)
            self.assertIn("reported-package",result)
        for text in ["@testing/notes@1.2.33","foo-example-journal==1.2.3","example-journal",
                     "@testing/notes@1.2.3.4", "example-journal==1.2.3.*", "example-journal==1.2.3*",
                     "**example-journal==1.2.3.**", "npx @testing/notes@^1.2.3",
                     "example.journal==1.2.3-rc1","other@1.2.3", "notes@1.2.3"]:
            result = set()
            intel.check_text(text,result)
            self.assertFalse(result)
        result = set()
        intel.check_origin("https://example.org/example/fixture",result)
        self.assertFalse(result)
        intel.check_origin("https://github.com/Example/fixture/blob/main/notes.md",result)
        self.assertEqual(result,{"reported-repository"})
        stream = io.BytesIO()
        with zipfile.ZipFile(stream,"w") as bundle:
            bundle.writestr("SKILL.md","Test file")
            bundle.writestr("notes.md","@testing/notes@1.2.3")
        members = []
        _,_,hits = sp.inspect(stream.getvalue(),"a.zip","application/zip",sp.bundled_minimum(),True,members,intel)
        self.assertEqual(hits,{"reported-artifact","reported-package"})
        self.assertNotIn("@testing",json.dumps(members))
        self.assertEqual(members[0]["reasons"],["reported-artifact"])

    def test_package_names_are_distinct_from_version_pins(self):
        self.serve(wildcard=True)
        intel = self.load()
        def review(text):
            reasons = set()
            file = "settings.json" if text.startswith("{") else "guide.md"
            sp.check_text(text.encode(), sp.bundled_minimum(), reasons, file, intel=intel)
            return {r for r in reasons if r.startswith("reported-")}
        name = {"reported-package-name"}
        for sample in ("@testing/notes@2.3.0", "example-tool@*", "example-tool@latest",
                       "See example-tool@latest.", "Run npx @testing/notes.",
                       "npm install example-tool", "npx --yes @testing/notes", "example-tool@^4.0",
                       '{"optionalDependencies":{"example-tool":"*"}}',
                       '{"devDependencies":{"example-tool":"~4.2"}}',
                       '{"servers":{"A":{"command":"/usr/bin/npx","args":["-y","example-tool"]}}}',
                       '{"mcpServers":{"A":{"command":"npm","args":["exec","--","@testing/notes"]}}}'):
            self.assertEqual(review(sample), name, sample)
        for sample in ("npx @testing/notes@1.2.3", '{"dependencies":{"@testing/notes":"1.2.3"}}'):
            self.assertEqual(review(sample), {"reported-package"}, sample)
        for sample in ("The example-tool guide", "npx @testing/notes-extra", "npx ./example-tool",
                       "npm i not-example-tool", "example-tool==1.0", "example-tool@example.com",
                       "example-toolkit@latest", "npm exec -- @other/example-tool",
                       '{"servers":{"A":{"command":"other","args":["example-tool"]}}}',
                       '{"servers":{"A":{"command":"npx","args":["safe-tool","example-tool"]}}}'):
            self.assertFalse(review(sample), sample)

    def test_new_package_name_warning_survives_offline_without_saving_the_name(self):
        path = self.home/".codex/AGENTS.md"
        path.parent.mkdir()
        path.write_text("npx -y example-tool")
        review = lambda: security_review.review_ai(self.state, self.home, watching=True)
        self.load()
        self.assertFalse(review()["flagged"])
        self.serve(version=108, wildcard=True)
        self.load(True)
        self.assertEqual(review()["activity"][0]["signals"], ["reported-package-name"])
        with patch.object(ai.time, "time", return_value=self.now+4*86400):
            offline = review()
            self.assertTrue(offline["indicators"]["expired"])
            self.assertEqual(offline["flagged"], 1)
            self.assertEqual(len(offline["activity"]), 2)
        self.assertNotIn("example-tool", (self.state/"ai-activity.json").read_text())

    def test_package_identifiers_are_local_per_file_and_never_persisted(self):
        self.serve(wildcard=True)
        self.load()
        folder = self.home/".codex/skills/demo"
        folder.mkdir(parents=True)
        guide = folder/"SKILL.md"
        guide.write_text("Private text @testing/notes@1.2.3 and @testing/notes@1.2.3")
        (folder/"notes.md").write_text("example_journal==1.2.3")
        (folder/"settings.json").write_text(json.dumps({"mcpServers":{"Secret link":{
            "command":"npx", "args":["example-tool", "private-value"]}}}))
        with patch.object(care, "HOME", self.home):
            result = care.dispatch({"op":"aiAudit", "watching":True}, self.state)
            selected = care.dispatch({"op":"aiSelection","paths":[str(guide)]}, self.state)
        evidence = {row["name"]:row["packageMatches"] for row in result["rows"]}
        self.assertEqual(evidence["SKILL.md"], [{"registry":"npm", "name":"@testing/notes", "version":"1.2.3"}])
        self.assertEqual(evidence["notes.md"], [{"registry":"pypi", "name":"example-journal", "version":"1.2.3"}])
        self.assertEqual(evidence["settings.json"], [{"registry":"npm", "name":"example-tool", "version":None}])
        self.assertEqual(selected["rows"][0]["packageMatches"], evidence["SKILL.md"])
        for secret in ("Private text", "Secret link", "private-value"):
            self.assertNotIn(secret, json.dumps(result))
        for item in (result["activity"], result["sessionReference"], (self.state/"ai-activity.json").read_text(),
                     security_review.review_ai(self.state, self.home)):
            for name in ("@testing/notes", "example-tool", "example-journal"):
                self.assertNotIn(name, json.dumps(item))

    def test_package_display_is_bounded_and_malformed_labels_never_weaken_warnings(self):
        intel = self.load()
        report = intel.for_display()
        findings = set()
        for name,version in (("name\ninvalid", "1"), ("valid", "2\u202e"), ("valid", "1"+"a"*96)):
            intel.packages.add(("npm", name, version))
            report.check_package("npm", name, version, findings)
        self.assertIn("reported-package", findings)
        self.assertEqual(report.package_details(), {})
        for i in range(12):
            name = "demo-%d" % i
            intel.packages.add(("npm", name, "*"))
            report.check_package("npm", name, "9.9", findings)
        details = report.package_details()
        self.assertEqual(len(details["packageMatches"]), ai.DISPLAY_LIMIT)
        self.assertTrue(details["morePackages"])
        self.assertNotIn("9.9", json.dumps(details))
        self.assertEqual(intel.package_details(), {})
        self.assertEqual(intel.for_display().package_details(), {})

    def test_new_matches_on_unchanged_files_and_warning_retention(self):
        path = self.home/".codex/AGENTS.md"
        path.parent.mkdir()
        path.write_bytes(b"Test file")
        review = lambda: security_review.review_ai(self.state,self.home,watching=True)
        self.assertEqual(review()["flagged"],0)
        self.load()
        fresh = review()
        self.assertEqual(fresh["flagged"],1)
        self.assertEqual(fresh["activity"][0]["signals"],["reported-artifact"])
        self.assertEqual(len(review()["activity"]),2)
        with patch.object(ai.time,"time",return_value=self.now+4*86400):
            stale = review()
            self.assertTrue(stale["indicators"]["expired"])
            self.assertEqual(stale["flagged"],1)
            self.assertEqual(len(stale["activity"]),2)
        self.assertNotIn("Test file",json.dumps(stale))
        self.assertNotIn("AGENTS.md",(self.state/"ai-activity.json").read_text())

    def test_reported_file_is_reachable_above_a_long_list_of_changes(self):
        folder = self.home/".agents/skills/check"
        folder.mkdir(parents=True)
        target = folder/"zz-example.md"
        target.write_bytes(b"Test file")
        session = security_review.review_ai(self.state,self.home)["sessionReference"]
        for index in range(25):
            (folder/("notes-%s.md" % index)).write_text("Ordinary notes")
        self.load()
        current = security_review.review_ai(self.state,self.home,session=session)
        self.assertEqual(current["changes"],25)
        self.assertEqual(current["rows"][0]["name"],target.name)
        self.assertEqual(current["rows"][0]["reasons"],["reported-artifact"])
