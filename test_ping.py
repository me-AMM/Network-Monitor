"""python test_ping.py  - when a device that does not answer becomes an incident (Phase 2, step 5). Nothing is pinged here."""
import testenv                                                      # first: keeps the tests away from real data
import queue, unittest
from unittest import mock

import events, monitor, worker

testenv.use_temp_files()
DOWN, UP = "no_response", "reachable"


class Ping(unittest.TestCase):
    def setUp(self):
        testenv.clean()
        events.init(testenv.TMP, monitor.get_all_incidents)
        self.addCleanup(setattr, events, "JOURNAL", None)
        self.start()

    def start(self):
        """The monitor starts (again)."""
        self.worker = worker.MonitorWorker([("cam", "192.168.1.30")], queue.Queue())
        self.worker.states = {"cam": self.worker._fresh("cam")}
        self.worker.swept.add("cam")                                 # do not look for the device on the network

    def ping(self, *results):
        for r in results:
            with mock.patch.object(monitor, "check", lambda ip: r):
                self.worker._round()

    def incidents(self):
        return [(r["status"], r["details"]) for r in monitor.get_incident_reports()]

    def test_one_or_two_lost_pings_are_no_incident(self):
        self.ping(UP, DOWN, UP, DOWN, DOWN, UP, DOWN, DOWN)
        self.assertEqual(self.incidents(), [])

    def test_three_in_a_row_are_one_incident(self):
        self.ping(UP, DOWN, DOWN, DOWN, DOWN, DOWN)
        self.assertEqual(len(self.incidents()), 1)
        self.assertIn("3 checks in a row", self.incidents()[0][1])
        self.assertNotIn("Already down", self.incidents()[0][1])

    def test_a_device_that_was_down_from_the_start_is_reported_once_and_labelled(self):
        self.ping(DOWN, DOWN)
        self.assertEqual(self.incidents(), [])
        self.ping(DOWN, DOWN, DOWN)
        self.assertEqual(len(self.incidents()), 1)
        self.assertTrue(self.incidents()[0][1].startswith("Already down when monitoring started"))
        self.start()                                                 # a restart must not report it again
        self.ping(DOWN, DOWN, DOWN, DOWN)
        self.assertEqual(len(self.incidents()), 1)

    def test_an_answer_closes_it_and_the_label_stays(self):
        self.ping(DOWN, DOWN, DOWN, UP)
        status, details = self.incidents()[0]
        self.assertEqual(status, "Resolved")
        self.assertIn("Already down", details)
        self.assertIn("responding to ping again", details)

    def test_the_next_outage_is_a_new_incident_without_the_label(self):
        self.ping(DOWN, DOWN, DOWN, UP, DOWN, DOWN, DOWN)
        self.assertEqual([s for s, _ in self.incidents()], ["Resolved", "Open"])
        self.assertNotIn("Already down", self.incidents()[1][1])

    def test_a_failed_write_is_tried_again(self):
        self.ping(UP, DOWN, DOWN)
        with mock.patch.object(events.JOURNAL, "_write", side_effect=OSError(28, "No space left on device")):
            self.ping(DOWN)
        self.assertEqual(self.incidents(), [])
        self.ping(DOWN)
        self.assertEqual(len(self.incidents()), 1)


if __name__ == "__main__":
    unittest.main()
