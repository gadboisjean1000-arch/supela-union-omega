"""Candidat expérimental Joker-54 / zéro formel, sans assertion physique."""
from dataclasses import dataclass
from fractions import Fraction
from itertools import product

SUITS = ('coeur', 'carreau', 'trefle', 'pique')
RANKS = range(1, 14)
CARDS = tuple(product(SUITS, RANKS)) + (('joker', 1), ('joker', 2))
ZERO = (Fraction(0),) * 54


def basis(card):
    if card not in CARDS:
        raise ValueError('Carte inconnue')
    return tuple(Fraction(int(c == card)) for c in CARDS)


def add(x, y):
    if len(x) != 54 or len(y) != 54:
        raise ValueError('Dimension invalide')
    return tuple(a + b for a, b in zip(x, y))


def reset_with_trace(state, delta, history, reason):
    if len(state) != 54 or len(delta) != 54:
        raise ValueError('Dimension invalide')
    return ZERO, history + ((state, delta, reason, ZERO),)


def joker_effect(card, rules=None):
    if card not in CARDS[-2:]:
        return ('not_applicable', None)
    if rules is None or card not in rules:
        return ('unknown', None)
    return ('specified', rules[card])


def review(claim, contradiction, admissible):
    return {'original': claim, 'objection': contradiction,
            'reopened': bool(admissible), 'verdict': 'undetermined'}
