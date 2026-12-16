import unittest

from secmod.verify import explore


class ModelTests(unittest.TestCase):
    def test_bounded_reachable_states_preserve_invariants(self):
        result = explore(4)
        self.assertGreater(result["states"], 100)
        self.assertGreater(result["transitions"], result["states"])
