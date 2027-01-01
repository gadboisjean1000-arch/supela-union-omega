"""Tests bornés du candidat Joker-54; aucune certification physique."""
import unittest
from experiments.joker54_zero import CARDS, ZERO, basis, add, reset_with_trace, joker_effect, review


class Joker54ZeroTests(unittest.TestCase):
    def test_54_distinct(self):
        self.assertEqual(len(CARDS), 54)
        self.assertEqual(len(set(CARDS)), 54)

    def test_52_plus_2(self):
        self.assertEqual(len(CARDS[:-2]), 52)
        self.assertEqual(len(CARDS[-2:]), 2)
        self.assertTrue(set(CARDS[:-2]).isdisjoint(CARDS[-2:]))

    def test_zero_neutral(self):
        x = basis(CARDS[0])
        self.assertEqual(add(x, ZERO), x)

    def test_distinct_origins(self):
        self.assertNotEqual(basis(CARDS[0]), basis(CARDS[-1]))

    def test_reset_preserves_trace(self):
        x, d = basis(CARDS[0]), basis(CARDS[-1])
        y, history = reset_with_trace(x, d, (), 'essai')
        self.assertEqual(y, ZERO)
        self.assertEqual(history[0], (x, d, 'essai', ZERO))

    def test_no_implicit_joker_authority(self):
        self.assertEqual(joker_effect(CARDS[-1])[0], 'unknown')
        self.assertEqual(joker_effect(CARDS[-1], {CARDS[-2]: 'wild'})[0], 'unknown')

    def test_reopen_not_refute(self):
        result = review('A', 'contre-exemple', True)
        self.assertTrue(result['reopened'])
        self.assertEqual(result['verdict'], 'undetermined')
        self.assertEqual(result['original'], 'A')

    def test_nonadmissible(self):
        self.assertFalse(review('A', 'bruit', False)['reopened'])


if __name__ == '__main__':
    unittest.main()
