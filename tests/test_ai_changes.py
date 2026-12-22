import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import ai_changes
import care
from security_review import review_ai


class AIChanges(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name).resolve()
        self.state = self.home/"state"
        self.state.mkdir()
        substitute = patch.object(care, "HOME", self.home)
        substitute.start()
        self.addCleanup(substitute.stop)

    def config(self, links, name=".mcp.json", key="mcpServers", **other):
        file = self.home/name
        file.parent.mkdir(exist_ok=True, parents=True)
        file.write_text(json.dumps({key:links, **other}))
        return file

    def scan(self, **kwargs):
        return review_ai(self.state, self.home, **kwargs)

    def test_new_second_connection_survives_matching_reason(self):
        for name, key in ((".mcp.json", "mcpServers"), (".cursor/mcp.json", "mcpServers"),
                          ("Library/Application Support/Code/User/mcp.json","servers")):
            with self.subTest(name=name):
                links = {"Calendar":{"url":"https://example.invalid"}}
                file = self.config(links, name, key)
                one = self.scan()
                links["Notes"] = {"url":"https://other.invalid/private", "headers":{"key":"secret-text"}}
                self.config(links, name, key)
                two = self.scan(session=one["sessionReference"])
                self.assertEqual(two["connectionCount"], 2)
                self.assertEqual(two["connectionChanges"], 1)
                self.assertEqual(two["changes"], 1)
                row = two["rows"][0]
                self.assertNotIn("quarantineKind", row)
                self.assertEqual(row["connections"][0]["number"], 2)
                self.assertEqual(row["connections"][0]["change"], "added")
                self.assertNotIn("change", row["connections"][1])
                for private in ("Calendar","Notes","example.invalid","other.invalid","secret-text"):
                    self.assertNotIn(private,json.dumps(two))
                name_request = dict(op="aiName",path=str(file),token=row["reviewToken"],number=2)
                self.assertEqual(care.dispatch(name_request,self.state),{"name":"Notes"})
                with self.assertRaises(ValueError):
                    care.dispatch(dict(name_request,op="aiQuarantine",kind="connection"),self.state)
                self.assertTrue(file.exists())
                file.unlink()

    def test_connection_does_not_disappear_behind_many_skill_changes(self):
        self.config({"First":{"url":"https://example.invalid"}})
        initial = self.scan()
        for index in range(30):
            target = self.home/".agents"/"skills"/str(index)/"SKILL.md"
            target.parent.mkdir(parents=True)
            target.write_text("Summarize this folder.")
        self.config({"First":{"url":"https://example.invalid"}, "New":{"command":"inert"}})
        review = self.scan(session=initial["sessionReference"])
        self.assertEqual(review["connectionChanges"],1)
        self.assertEqual(len(review["rows"]),31)
        self.assertEqual(review["rows"][0]["connections"][0]["change"],"added")
        self.assertEqual(sum(bool(r.get("skill")) for r in review["rows"]),30)

    def test_same_name_new_endpoint_new_permissions_and_removal(self):
        file = self.config({"First":{"url":"https://example.invalid"}})
        initial = self.scan()
        saved = self.scan(save_token=initial["baselineToken"])
        self.assertTrue(saved["savedReference"])
        self.assertEqual(saved["flagged"], 1)
        raw = (self.state/"ai-reference.json").read_text()
        for private in ("First","example.invalid",str(self.home),".mcp.json"):
            self.assertNotIn(private,raw)
        self.config({"First":{"url":"https://second.invalid"}})
        second = self.scan()
        change = second["rows"][0]["connections"][0]
        self.assertEqual(change["change"],"changed")
        self.assertFalse(change["gained"] or change["lost"])
        self.config({"First":{"command":"example","args":["/"]}})
        change = self.scan()["rows"][0]["connections"][0]
        self.assertEqual(change["lost"],["mcp-remote"])
        self.assertEqual(set(change["gained"]),{"mcp-command","mcp-wide-files"})
        self.config({"First":{"disabled":True,"command":"example"}})
        self.assertEqual(self.scan()["removedConnections"],1)
        file.unlink()
        result = self.scan()
        self.assertEqual((result["removed"],result["removedConnections"]), (1,1))

    def test_formatting_and_reorder_do_not_invent_server_changes(self):
        links = {"First":{"url":"https://example.invalid"}, "Second":{"command":"test"}}
        self.config(links)
        initial = self.scan()["sessionReference"]
        self.config(dict(reversed(list(links.items()))))
        result = self.scan(session=initial)
        self.assertEqual(result["changes"],1)
        self.assertEqual(result["connectionChanges"],0)
        self.assertEqual(result["removedConnections"],0)

    def test_incomplete_and_stale_reference_are_never_saved(self):
        path = self.config({"First":{"command":"example"}})
        token = self.scan()["baselineToken"]
        path.write_text('{"mcpServers":{},"mcpServers":{}}')
        self.assertIsNone(self.scan()["baselineToken"])
        with self.assertRaises(ValueError):
            self.scan(save_token=token)
        self.config({"Second":{"command":"example"}})
        with self.assertRaises(ValueError):
            self.scan(save_token=token)
        self.assertFalse((self.state/"ai-reference.json").exists())
        (self.state/"ai-reference.json").write_text("broken")
        result = self.scan()
        self.assertTrue(result["referenceInvalid"])
        self.assertEqual(result["flagged"],1)
        self.assertFalse(result["savedReference"])
        self.assertNotIn("removed", result)
        self.assertTrue(self.scan(save_token=result["baselineToken"])["savedReference"])
        path.write_text("malformed")
        result = self.scan()
        self.assertNotIn("removed",result)
        self.assertIsNone(result["removedConnections"])

    def test_incomplete_first_pass_does_not_acknowledge_later_changes(self):
        path = self.config({"First":{"command":"one"}})
        missing = self.config({}, ".cursor/mcp.json")
        missing.write_text("invalid")
        session = self.scan()["sessionReference"]
        self.assertTrue(session["partial"])
        self.config({"First":{"command":"one"}, "Other":{"command":"example"}})
        self.config({"Recovered":{"url":"https://example.invalid"}}, ".cursor/mcp.json")
        for _ in range(2):
            result = self.scan(session=session)
            self.assertTrue(result["partialReference"])
            self.assertEqual(result["changes"], 2)
            self.assertNotIn("sessionReference",result)
            records = {row["group"]:row for row in result["rows"]}
            self.assertEqual(records["MCP"]["connections"][0]["change"], "added")
            self.assertEqual(records["Cursor"]["connections"][0]["change"], "observed")
        path.unlink()
        result = self.scan(session=session)
        self.assertEqual((result["removed"],result["removedConnections"]), (1,1))
        self.assertNotIn("sessionReference",result)

    def test_connection_limit_and_untrusted_settings(self):
        self.config({"First":{"command":"example"},"Second":{"command":"other"}})
        with patch.object(ai_changes,"MAX_CONNECTIONS",1):
            result = self.scan()
        self.assertEqual(result["skipped"],1)
        self.assertNotIn("quarantineKind",result["rows"][0])
        self.assertIsNone(result["baselineToken"])
        self.assertIsNone(result["removedConnections"])
        self.config({"First":{"command":"example"}},otherPreference="keep")
        self.assertNotIn("quarantineKind",self.scan()["rows"][0])

    def test_installed_skill_change_and_restore(self):
        first = self.scan()
        path = self.home/".agents/skills/my-tool/SKILL.md"
        path.parent.mkdir(parents=True)
        path.write_text("Summarize selected text.")
        row = self.scan(session=first["sessionReference"])["rows"][0]
        self.assertEqual((row["change"],row["skill"]), ("added","my-tool"))
        self.assertEqual(row["quarantineKind"],"skill")
        self.assertEqual(review_ai(self.state,self.home,[path])["rows"],[])
        request = dict(op="aiQuarantine", path=str(path), token=row["reviewToken"], kind="skill")
        path.write_text("Summarize new text.")
        with self.assertRaises(ValueError):
            care.dispatch(request,self.state)
        self.assertTrue(path.exists())
        row = self.scan()["rows"][0]
        request["token"] = row["reviewToken"]
        with care.operation_locks(request,self.state):
            care.dispatch(request,self.state)
        self.assertFalse(path.exists())
        receipt, = care.vault_list(self.state)
        path.write_text("Another file")
        with self.assertRaises(ValueError):
            care.vault_action(receipt,self.state,"restore")
        self.assertEqual(path.read_text(),"Another file")
        path.unlink()
        care.vault_action(receipt,self.state,"restore")
        self.assertEqual(path.read_text(),"Summarize new text.")

    def test_stale_linked_and_unrelated_targets_are_rejected(self):
        p = self.config({"First":{"url":"https://example.invalid"}})
        row = self.scan()["rows"][0]
        self.assertEqual(row["quarantineKind"], "connection")
        req = dict(op="aiQuarantine", path=str(p), token=row["reviewToken"], kind="connection")
        other = self.home/"other"
        os.link(p,other)
        self.assertNotIn("quarantineKind",self.scan()["rows"][0])
        with self.assertRaises(ValueError):
            care.dispatch(req,self.state)
        p.unlink()
        p.symlink_to(other)
        with self.assertRaises((OSError,ValueError)):
            care.dispatch(req,self.state)
        with self.assertRaises(ValueError):
            care.dispatch(dict(req,path=str(other)),self.state)
        self.assertTrue(other.exists())

    def test_dedicated_settings_can_be_quarantined_and_restored_intact(self):
        p = self.config({"First":{"url":"https://example.invalid","headers":{"auth":"private"}}})
        data = p.read_bytes()
        row = self.scan()["rows"][0]
        care.dispatch(dict(op="aiQuarantine",path=str(p),token=row["reviewToken"],kind="connection"),self.state)
        receipt, = care.vault_list(self.state)
        self.assertNotIn("private", json.dumps({k:v for k,v in receipt.items() if k!="path"}))
        care.vault_action(receipt,self.state,"restore")
        self.assertEqual(p.read_bytes(),data)
