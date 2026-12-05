import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import verify_harness as h


class T(unittest.TestCase):
    def test_suite(self):
        self.assertEqual(h.run_suite(), h.EXPECTED)

    def test_delimiter_swap(self):
        self.assertNotEqual(h.frame(b"alice|1", b"jti1"), h.frame(b"alice", b"1|jti1"))


if __name__ == "__main__":
    unittest.main()
