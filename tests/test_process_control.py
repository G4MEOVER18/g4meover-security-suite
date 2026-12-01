import sys
import time
import unittest
from utils.process_control import stream_process


class ProcessControlTests(unittest.TestCase):
    def test_output_and_exit(self):
        events = list(stream_process([sys.executable, "-c", "print('hello')"], 5))
        self.assertIn(("line", "hello"), events)
        self.assertIn(("exit", 0), events)

    def test_silent_process_timeout(self):
        started = time.monotonic()
        events = list(stream_process([sys.executable, "-c", "import time; time.sleep(30)"], 0.3))
        self.assertIn(("timeout", None), events)
        self.assertLess(time.monotonic() - started, 5)

    def test_cancelled_before_start(self):
        self.assertEqual(list(stream_process(["not-a-program"], 1, cancelled=lambda: True)),
                         [("cancelled", None)])

    def test_cancel_running_process(self):
        started = time.monotonic()
        events = list(stream_process(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            10, cancelled=lambda: time.monotonic() - started > 0.3,
        ))
        self.assertEqual(events[-1], ("cancelled", None))
        self.assertLess(time.monotonic() - started, 5)

    def test_nonzero_exit(self):
        events = list(stream_process([sys.executable, "-c", "raise SystemExit(7)"], 5))
        self.assertEqual(events[-1], ("exit", 7))


if __name__ == "__main__":
    unittest.main()
