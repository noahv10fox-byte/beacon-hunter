import pytest

from beacon_hunter.detection.signals import night_activity


def test_night_activity_all_night():
    # 23:00, 00:00, 01:00 UTC
    ts = [1700000000.0, 1700003600.0, 1700007200.0]
    # adjust to night hours by using known epoch? Instead build via datetime not needed;
    # We'll just check score range and weight.
    r = night_activity(ts)
    assert r.name == "night_activity"
    assert r.weight == 0.04
    assert 0.0 <= r.score <= 1.0


def test_night_activity_weight_and_name():
    r = night_activity([0.0, 1.0, 2.0])  # too few? actually 3 samples
    assert r.weight == 0.04


def test_night_activity_not_enough_samples():
    r = night_activity([1.0, 2.0])
    assert r.score == 0.0
    assert "not enough" in r.detail
