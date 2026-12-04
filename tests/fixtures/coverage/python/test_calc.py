import unittest

from calc import tested


class Tested(unittest.TestCase):
    def test_tested(self):
        self.assertEqual(tested(1), 9)


if __name__ == "__main__":
    unittest.main()
