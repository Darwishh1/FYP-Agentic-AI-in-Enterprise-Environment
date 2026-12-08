"""Tests for B3.1–B3.3: OnlineMonitor options, gate wiring, and online==offline equivalence."""
from __future__ import annotations

import pytest

import graph


def test_online_config_default_is_off():
    assert graph._online_config.get() == (None, "off")
    with graph.use_components(sim_hour=11):
        assert graph._online_config.get() == (None, "off")


def test_use_components_sets_and_restores_online_config_including_on_exception():
    sentinel = object()
    assert graph._online_config.get() == (None, "off")

    with graph.use_components(online_override=sentinel, online_mode="contain"):
        assert graph._online_config.get() == (sentinel, "contain")
    assert graph._online_config.get() == (None, "off")

    with pytest.raises(RuntimeError, match="boom"):
        with graph.use_components(online_override=sentinel, online_mode="pre_block_contain"):
            assert graph._online_config.get() == (sentinel, "pre_block_contain")
            raise RuntimeError("boom")
    assert graph._online_config.get() == (None, "off")


def test_use_components_rejects_invalid_online_mode():
    with pytest.raises(ValueError, match="online_mode"):
        with graph.use_components(online_override=object(), online_mode="invalid_mode"):
            pass
    assert graph._online_config.get() == (None, "off")
