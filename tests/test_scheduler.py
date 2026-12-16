"""Tests fuer Korpus-Priorisierung und -Minimierung."""

from __future__ import annotations

import random

from kvr.fuzzing.corpus import Corpus
from kvr.fuzzing.scheduler import (
    CorpusEntry,
    coverage_frequencies,
    minimize_corpus,
    rarity_weights,
    weighted_choice,
)


def test_coverage_frequencies():
    entries = [
        CorpusEntry(data=b"a", coverage=frozenset({1, 2})),
        CorpusEntry(data=b"b", coverage=frozenset({2, 3})),
    ]
    assert coverage_frequencies(entries) == {1: 1, 2: 2, 3: 1}


def test_rarity_weights_prefers_rare_coverage():
    rare = CorpusEntry(data=b"a", coverage=frozenset({99}))          # PC 99 nur hier
    common = CorpusEntry(data=b"b", coverage=frozenset({1}))
    common2 = CorpusEntry(data=b"c", coverage=frozenset({1}))
    weights = rarity_weights([rare, common, common2])
    # PC 99: Haeufigkeit 1 -> Gewicht 1.0; PC 1: Haeufigkeit 2 -> Gewicht 0.5
    assert weights[0] > weights[1]


def test_rarity_weights_no_coverage_has_base_weight():
    assert rarity_weights([CorpusEntry(data=b"x")]) == [0.1]


def test_weighted_choice_follows_weights():
    rng = random.Random(0)
    a = CorpusEntry(data=b"a")
    b = CorpusEntry(data=b"b")
    counts = {id(a): 0, id(b): 0}
    for _ in range(1000):
        chosen = weighted_choice(rng, [a, b], [9.0, 1.0])
        counts[id(chosen)] += 1
    assert counts[id(a)] > counts[id(b)] * 3  # a klar bevorzugt


def test_minimize_corpus_drops_redundant():
    big = CorpusEntry(data=b"xxxxxxxx", coverage=frozenset({1, 2, 3}))
    redundant = CorpusEntry(data=b"yy", coverage=frozenset({1, 2}))
    extra = CorpusEntry(data=b"z", coverage=frozenset({4}))
    kept = minimize_corpus([big, redundant, extra])
    covered = set().union(*(e.coverage for e in kept))
    assert covered == {1, 2, 3, 4}
    assert redundant not in kept  # vollstaendig von `big` abgedeckt
    assert big in kept and extra in kept


def test_minimize_corpus_prefers_smaller_on_tie():
    small = CorpusEntry(data=b"a", coverage=frozenset({1, 2}))
    large = CorpusEntry(data=b"aaaaaaaa", coverage=frozenset({1, 2}))
    kept = minimize_corpus([large, small])
    assert kept == [small]


def test_corpus_coverage_sidecar_roundtrip(tmp_path):
    corpus = Corpus(tmp_path)
    corpus.add(b"payload", coverage=frozenset({10, 20, 30}))
    entries = corpus.load_entries()
    assert len(entries) == 1
    assert entries[0].coverage == frozenset({10, 20, 30})

    corpus.remove(entries[0].path)
    assert corpus.load_entries() == []
    assert not list(tmp_path.glob("*.cov"))
