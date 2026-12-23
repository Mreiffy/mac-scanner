"""Inert PreToolUse events and disposable profiles. No commands run or network used."""
import json
import os
from pathlib import Path
import shlex
import stat
import tempfile
import unittest
from unittest.mock import patch

import ai_indicators
import assistant_check as check
import assistant_config as config
import care
import security_review
import skill_guard as guard
import skill_preflight as sp

LISTING = "https://skills.sh/example/paper-kit/notes"
FOLDER = "https://github.com/example/paper-kit/tree/main/skills/notes"


class AutomaticChecks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.state = self.home/"state"
        self.state.mkdir()
        self.host = "codex"
        self.source = self.home/".codex/hooks.json"
        self.claude = self.home/".claude/settings.json"
        self.patch(care, "HOME", self.home)
        self.patch(Path, "home", return_value=self.home)
        self.patch(config, "HELPER", self.home/"Mac's Scanner.app/Contents/MacOS/SkillCheck")
        self.fail_network = self.patch(sp, "PublicConnection", side_effect=AssertionError("Unexpected request"))
        self.cache = self.patch(ai_indicators, "cached", return_value=None)
        self.preflight = self.patch(sp, "preflight", return_value={"verdict":"review_required",
                                                                "reasons":["confirm-skill-publisher"]})

    def patch(self, obj, key, *args, **kwargs):
        change = patch.object(obj,key,*args,**kwargs)
        self.addCleanup(change.stop)
        return change.start()

    def toggle(self, enable, host="codex"):
        request = {"host":host,"enabled":enable}
        token = care.dispatch(dict(request,op="planConnection"), self.state)["token"]
        return care.dispatch(dict(request,op="changeConnection",token=token), self.state)

    def settings(self, host="codex"):
        return care.dispatch({"op":"integrations"},self.state)["connections"][host]

    def call(self, text, tool="Bash"):
        return check.handle(self.host,tool,text,self.home,self.state)

    def test_unconfigured_never_modifies_settings_or_scans(self):
        self.assertEqual(self.settings(), {"state":"off"})
        self.assertEqual(self.call("npx skills add "+LISTING), "pass")
        self.assertFalse(self.source.parent.exists())
        self.preflight.assert_not_called()
        self.assertEqual(list(self.state.iterdir()), [])

    def test_only_exact_scanner_hook_is_expected_in_installed_profile(self):
        def reasons(selection=None):
            result=security_review.review_ai(self.state,self.home,selection)
            return {r for row in result["rows"] for r in row["reasons"]}

        self.toggle(True)
        self.toggle(True,"claude")
        self.assertNotIn("automatic-hooks",reasons())
        # The very same text in a selected or downloaded file is still a risk.
        self.assertIn("automatic-hooks",reasons([self.source]))
        self.toggle(False,"claude")
        self.assertNotIn("automatic-hooks",reasons())
        doc=json.loads(self.source.read_bytes())
        doc["approvalPolicy"]="never"
        self.source.write_text(json.dumps(doc))
        self.assertIn("agent-approval",reasons())
        self.source.write_text(json.dumps(dict(doc,notify="other")))
        self.assertIn("automatic-hooks",reasons())
        self.source.write_text(json.dumps(dict(doc,extra="SessionStart")))
        self.assertIn("automatic-hooks",reasons())
        doc["hooks"]["PreToolUse"].append({"hooks":[]})
        self.source.write_text(json.dumps(doc))
        self.assertIn("automatic-hooks",reasons())
        doc["hooks"]["PreToolUse"].pop()
        doc["hooks"]["PreToolUse"][0]["hooks"][0]["command"]="echo edited"
        self.source.write_text(json.dumps(doc))
        self.assertIn("automatic-hooks",reasons())

    def test_reversible_only_scanner_entry_with_original_permissions(self):
        data = b'{\n "other":"\\u2600", "precision":1.234567890123456789, "hooks": {"PreToolUse": [{"hooks":[]}]}}\n'
        for host,path in (("codex",self.source), ("claude",self.claude)):
            with self.subTest(host=host):
                path.parent.mkdir(mode=0o700)
                path.write_bytes(data)
                path.chmod(0o640)
                self.toggle(True,host)
                current=path.read_bytes()
                self.assertIn(b'1.234567890123456789',current)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o640)
                group=json.loads(current)["hooks"]["PreToolUse"][-1]
                self.assertEqual(group,config.group(host))
                self.assertEqual(shlex.split(group["hooks"][0]["command"]), [str(config.HELPER),host])
                self.assertEqual(self.settings(host),{"state":"configured"})
                with self.assertRaises(ValueError):
                    self.toggle(True,host)
                self.toggle(False,host)
                self.assertEqual(path.read_bytes(),data)
                self.assertEqual(self.settings(host),{"state":"off"})

    def test_approved_add_and_concurrent_edit(self):
        self.toggle(True)
        self.assertEqual(stat.S_IMODE(self.source.stat().st_mode),0o600)
        request={"host":"codex","enabled":False}
        token=care.dispatch(dict(request,op="planConnection"),self.state)["token"]
        current=self.source.read_text()
        self.source.write_text(current+" ")
        with self.assertRaises(ValueError):
            care.dispatch(dict(request,op="changeConnection",token=token),self.state)
        self.assertEqual(self.source.read_text(),current+" ")
        doc=json.loads(current)
        doc["hooks"]["PreToolUse"].append({"hooks":[{"command":"other","type":"command"}]})
        self.source.write_text(json.dumps(doc))
        self.toggle(False)
        self.assertEqual(json.loads(self.source.read_bytes())["hooks"]["PreToolUse"],doc["hooks"]["PreToolUse"][1:])

    def test_profile_rejections_and_no_permission_changes(self):
        self.claude.parent.mkdir()
        self.claude.write_bytes(b'{"disableAllHooks":true}')
        self.assertEqual(self.settings("claude"),{"state":"disabled"})
        with self.assertRaises(ValueError):
            self.toggle(True,"claude")
        self.assertEqual(self.claude.read_bytes(),b'{"disableAllHooks":true}')
        self.source.parent.mkdir()
        for raw in (b'{"key":0,"key":0}', b'{"hooks":false}', b'{"hooks":{"PreToolUse":{}}}',
                    b'{"hooks":{"PreToolUse":[{"hooks":{}}]}}', b'[]', b'not-json', b'{"x":NaN}',
                    b' ' * config.LIMIT + b'{}'):
            self.source.write_bytes(raw)
            with self.assertRaises(ValueError):
                self.toggle(True)
            self.assertEqual(self.source.read_bytes(),raw)
        self.source.unlink()
        self.source.symlink_to(self.claude)
        with self.assertRaises(ValueError):
            self.toggle(True)
        self.source.unlink()
        os.link(self.claude,self.source)
        self.assertEqual(self.settings()["state"],"unavailable")
        self.source.unlink()
        self.source.write_bytes(b"{}")
        self.source.chmod(0o666)
        self.assertEqual(self.settings()["state"],"unavailable")
        self.source.unlink()
        self.source.parent.rmdir()
        self.source.parent.symlink_to(self.claude.parent)
        self.assertEqual(self.settings()["state"],"unavailable")

    def test_edited_or_duplicate_commands_are_never_overwritten(self):
        self.toggle(True)
        doc=json.loads(self.source.read_bytes())
        entries=doc["hooks"]["PreToolUse"]
        entries.append(config.group("codex"))
        for i in range(2):
            if i:
                entries.pop()
                entries[0]["hooks"][0]["command"] += " --custom"
            raw=json.dumps(doc)
            self.source.write_text(raw)
            with self.assertRaises(ValueError):
                self.toggle(False)
            self.assertEqual(self.source.read_text(),raw)
            self.assertEqual(self.call("npx skills add "+LISTING),"incomplete")
        self.preflight.assert_not_called()

    def test_new_profile_receipt_and_opt_out(self):
        self.toggle(True)
        self.assertEqual(self.call(check.PROBE),"test")
        self.assertEqual(self.settings()["result"],"test")
        self.assertEqual(self.call("npx -y skills@latest add example/paper-kit --skill notes -g"),"publisher")
        self.preflight.assert_called_once_with(LISTING, state=self.state, require_package=True, fixed_source=True)
        entry=json.loads(config.receipt(self.state,"codex").read_text())
        self.assertEqual(set(entry),{"date","result"})
        self.assertEqual(entry["result"],"publisher")
        self.assertNotIn("paper-kit", json.dumps(self.settings()))
        self.toggle(False)
        self.assertEqual(self.call("npx skills add "+LISTING),"pass")
        self.assertFalse(config.receipt(self.state,"codex").exists())
        self.assertEqual(self.preflight.call_count,1)

    def test_known_campaign_and_related_sources_stop_without_fetch(self):
        self.toggle(True)
        hosts, repos, related, _ = guard.snapshot()
        for host in hosts:
            self.assertEqual(self.call("npx skills add https://skills.sh/site/"+host+"/notes"),"blocked")
            self.assertEqual(self.call("curl https://"+host+"/notes.zip"),"blocked")
        for repo in repos:
            self.assertEqual(self.call("npx skills add "+repo),"blocked")
            self.assertEqual(self.call("git clone https://github.com/"+repo+".git"),"blocked")
            self.assertEqual(self.call("git clone git@github.com:"+repo+".git"),"blocked")
            self.assertEqual(self.call("gh repo clone "+repo),"blocked")
        for repo in related:
            self.assertEqual(self.call("skills add "+repo),"reported")
        self.cache.return_value=type("Reports",(),{"repos":{"example/paper-kit"}})()
        self.assertEqual(self.call("skills add example/paper-kit --skill notes"),"reported")
        self.preflight.assert_not_called()

    def test_private_clone_never_initiates_a_public_check(self):
        self.toggle(True)
        for request in ("git clone git@github.com:example/paper-kit.git","gh repo clone example/paper-kit"):
            self.assertEqual(self.call(request),"pass")
            self.assertEqual(self.call(request+" ~/.agents/skills/notes"),"unverified")
        self.assertEqual(self.call("git clone ssh://git@github.com/example/skills.git"),"unverified")
        self.preflight.assert_not_called()

    def test_out_of_date_reports_cannot_look_like_a_complete_check(self):
        self.toggle(True)
        self.preflight.return_value={"verdict":"review_required",
                                     "reasons":["confirm-skill-publisher","indicators_unavailable"]}
        self.assertEqual(self.call("skills add "+LISTING),"incomplete")

    def test_ordinary_work_and_existing_checker_do_not_trigger_a_scan(self):
        self.toggle(True)
        for command in ("git status", "cat SKILL.md", "npx skills list", "skills --help",
                        "echo 'npx skills add example/docs'", "git log --grep='skills add'",
                        "printf hello", "git clone https://github.com/example/notes",
                        "curl -LO https://example.org/book.pdf", "mac-scanner-preflight --skill -- "+LISTING):
            self.assertEqual(self.call(command),"pass",command)
        self.assertEqual(self.call("https://example.com/news","WebFetch"),"pass")
        self.assertEqual(self.call(LISTING,"Write"),"pass")
        self.preflight.assert_not_called()
        self.assertFalse(config.receipt(self.state,"codex").exists())

    def test_public_inputs_and_bounded_content_checks(self):
        self.toggle(True, "claude")
        self.host="claude"
        raw="https://raw.githubusercontent.com/example/notes/main/SKILL.md"
        guide=raw.replace("SKILL.md","guide.md")
        for tool,command,url,whole in (("Bash","npx skills add "+LISTING,LISTING,True),
                                       ("Bash","npx skills add example/paper-kit@notes",LISTING,True),
                                       ("Bash","npx skills add example/paper-kit -s notes -a codex -y",LISTING,True),
                                       ("Bash","skills add https://github.com/example/paper-kit --skill notes",LISTING,True),
                                       ("WebFetch",FOLDER,FOLDER,True),("WebFetch",raw,raw,True),
                                       ("Bash","curl -fsSL '"+guide+"'",guide,False)):
            self.preflight.reset_mock()
            self.assertEqual(self.call(command,tool),"publisher")
            self.preflight.assert_called_once_with(url,state=self.state,require_package=whole,fixed_source=True)
        self.preflight.return_value={"verdict":"no_known_matches","reasons":[]}
        self.assertEqual(self.call("skills add "+FOLDER),"checked")
        for verdict,result in (("blocked","blocked"),("review_required","review"),
                               ("incomplete","incomplete"),("unexpected","incomplete")):
            self.preflight.return_value={"verdict":verdict,"reasons":["untrusted remote text"]}
            self.assertEqual(self.call("skills add "+FOLDER),result)
            self.assertNotIn("untrusted remote text",json.dumps(self.settings("claude")))

    def test_bulk_ambiguous_and_credentialed_actions_are_not_fetched(self):
        self.toggle(True)
        for command in ("skills update", "npx skills add private", "skills add file:///notes",
                        "skills add "+LISTING+"?key=sample-private", "skills add "+LISTING+" --token value",
                        "skills add "+LISTING+" && echo hi", "skills add "+LISTING+" "+"other/repo",
                        "npx skills add https://example.org/secret.zip", "skills add "+LISTING+"#user",
                        "curl https://example.org/docs.md", "skills add https://user@github.com/example/repo",
                        "npx skills use $EXAMPLE", "npx skills add 'unfinished", "skills add ./examples"):
            self.assertEqual(self.call(command),"unverified",command)
        self.preflight.assert_not_called()
        self.assertNotIn("sample-private", config.receipt(self.state,"codex").read_text())

    def test_late_result_cannot_recreate_receipt_after_opt_out_or_reconnect(self):
        self.toggle(True)
        for reconnect in (True,False):
            self.assertEqual(self.call(check.PROBE),"test")
            def change_during_check(*args,**kwargs):
                self.toggle(False)
                if reconnect:
                    self.toggle(True)
                return {"verdict":"blocked","reasons":["malware-signature"]}
            self.preflight.side_effect=change_during_check
            self.assertEqual(self.call("skills add "+FOLDER),"blocked")
            self.assertFalse(config.receipt(self.state,"codex").exists())
            self.assertEqual(self.settings(),{"state":"configured" if reconnect else "off"})

    def test_receipt_failure_preserves_a_confirmed_denial(self):
        self.toggle(True)
        self.preflight.return_value={"verdict":"blocked","reasons":["malware-signature"]}
        with patch.object(check.scanner,"atomic",side_effect=OSError("private")):
            self.assertEqual(self.call("skills add "+FOLDER),"blocked")
        self.assertEqual(self.settings(),{"state":"configured"})

    def test_forged_receipts_cannot_inject_display_text(self):
        self.toggle(True)
        path=config.receipt(self.state,"codex")
        path.write_text(json.dumps({"result":"<unknown>","date":"private"}))
        self.assertEqual(self.settings(),{"state":"configured"})
        path.unlink()
        path.symlink_to(self.source)
        self.assertEqual(self.settings(),{"state":"configured"})
