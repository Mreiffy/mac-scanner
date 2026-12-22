import datetime
import fcntl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import scanner


class BackgroundDefinitions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        self.db = self.state/"definitions"
        self.db.mkdir()
        self.clock = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)

    def stamp(self, seconds=0):
        return (self.clock + datetime.timedelta(seconds=seconds)).isoformat()

    def seed(self, seconds=0):
        for name in scanner.DATABASES:
            (self.db/(name+".cvd")).touch()
        (self.db/"daily.cvd").write_bytes(b"ClamAV-VDB:date:231:1:90:x:x:fixture:1700000000".ljust(512))
        return {"checked":self.stamp(seconds), "versions":{"daily":"231", "bytecode":"20", "main":"63"}}

    def test_initial_opt_in_and_no_duplicate_download(self):
        def deliver(*_):
            with (self.state/"definitions.lock").open("a") as probe:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return self.seed()
        with patch.object(scanner,"update_definitions",side_effect=deliver) as update:
            self.assertEqual(scanner.maintain_definitions(self.state)["status"],"first")
            update.assert_not_called()
            self.assertEqual(scanner.maintain_definitions(self.state,True)["status"],"current")
            self.assertGreater(scanner.maintain_definitions(self.state)["delay"],21000)
            update.assert_called_once()
            self.assertFalse((self.state/"history").exists())
            (self.db/"bytecode.cvd").unlink()
            self.assertEqual(scanner.maintain_definitions(self.state)["status"],"current")
            self.assertEqual(update.call_count,2)

    def test_due_after_sleep_and_clock_changes(self):
        for delta, expected in [(-21500,100),(-21600,0),(-86400,0),(7200,0)]:
            health = {"success":self.seed(delta),"daily":{"version":"231"},"missing":[]}
            self.assertEqual(scanner.maintenance_delay(health,self.clock),expected)
        health["success"] = self.seed()
        health["daily"]["version"] = "230"
        self.assertEqual(scanner.maintenance_delay(health,self.clock),0)
        health["success"]["checked"] = "invalid"
        health["daily"]["version"] = "231"
        self.assertEqual(scanner.maintenance_delay(health,self.clock),0)

    def test_retry_and_cooldown_survive_relaunch(self):
        self.seed()
        failure = scanner.UpdateFailure("Service cooling down",self.stamp(3600))
        with patch.object(scanner,"update_definitions",side_effect=failure) as update:
            self.assertEqual(scanner.maintain_definitions(self.state)["status"],"retry")
            self.assertGreater(scanner.maintain_definitions(self.state,True)["delay"],3500)
            update.assert_called_once()
        health = scanner.definition_health(self.state)
        self.assertEqual(scanner.maintenance_delay(health,self.clock,True),3600)
        self.assertEqual(scanner.maintenance_delay(health,self.clock+datetime.timedelta(hours=2)),0)

    def test_manual_recovery_after_offline(self):
        self.seed()
        with patch.object(scanner,"update_definitions",side_effect=OSError("Offline")):
            self.assertEqual(scanner.maintain_definitions(self.state)["status"],"retry")
        with patch.object(scanner,"update_definitions",return_value=self.seed()) as update:
            self.assertGreater(scanner.maintain_definitions(self.state)["delay"],850)
            update.assert_not_called()
            self.assertEqual(scanner.maintain_definitions(self.state,True)["status"],"current")
            self.assertNotIn("failure",scanner.definition_health(self.state))

    def test_concurrent_scan_does_not_wait(self):
        with (self.state/"definitions.lock").open("a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            with patch.object(scanner,"update_definitions") as update:
                self.assertEqual(scanner.maintain_definitions(self.state,True),{"status":"busy","delay":60})
                update.assert_not_called()
