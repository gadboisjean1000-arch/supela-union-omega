"""Standalone candidate tests: python -m unittest discover -s tests -p 'test_quarantine_gate_candidate.py'"""
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'experiments'))
from quarantine_gate import Record, Status, quarantine, decide, may_execute

class QuarantineGateTests(unittest.TestCase):
    def test_unknown_never_executes(self):
        self.assertFalse(may_execute(Record('a')))
    def test_quarantine_never_executes(self):
        self.assertFalse(may_execute(quarantine(Record('a'), 'alert')))
    def test_no_auto_release(self):
        r = quarantine(Record('a'), 'alert')
        with self.assertRaises(PermissionError):
            decide(r, Status.RELEASED, human_authorized=False)
    def test_human_release(self):
        r = quarantine(Record('a'), 'alert')
        self.assertTrue(may_execute(decide(r, Status.RELEASED, human_authorized=True)))
    def test_human_rejection(self):
        r = quarantine(Record('a'), 'alert')
        self.assertFalse(may_execute(decide(r, Status.REJECTED, human_authorized=True)))
    def test_terminal_not_requarantined(self):
        r = decide(quarantine(Record('a'), 'alert'), Status.REJECTED, human_authorized=True)
        with self.assertRaises(ValueError):
            quarantine(r, 'repeat')
    def test_unknown_is_not_unsat(self):
        self.assertEqual(Record('a').status, Status.UNKNOWN)
    def test_immutable_original(self):
        r = Record('a')
        quarantine(r, 'alert')
        self.assertEqual(r.status, Status.UNKNOWN)

if __name__ == '__main__':
    unittest.main()
