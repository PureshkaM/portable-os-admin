import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("measure_stop", Path(__file__).parents[1] / "tools/stand/measure_stop.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


def test_late_exchange_and_missing_evidence():
    samples = dict(input=[[t, t < 10 and t != 3] for t in range(63)],
                   frames=[[t, t <= 59] for t in range(63)])
    limits = dict(origin=0, step=1, limit=60, error=.01)
    report = probe.measure(samples, **limits)
    assert report["input"]["last"] == 9
    assert report["upper"] == 60.01 and report["result"].startswith("превышение")
    samples["frames"][59][1] = False
    assert probe.measure(samples, **limits)["result"] == "в пределах"
    samples["frames"].pop(40)
    assert probe.measure(samples, **limits)["result"] == "не подтверждено"


def test_observation_includes_late_restart_after_deadline(monkeypatch):
    import pytest
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "tools/stand"))
    from accept_timing import bounds

    probes = [n / 4 for n in range(90, 400)]
    args = ([30, 31], probes, probes, 30, 29.9, 60)
    assert bounds([30, 31, 32], *args)[1]["result"] == "в пределах"
    assert bounds([30, 31, 32, 96], *args)[1]["result"].startswith("превышение")
    with pytest.raises(ValueError):
        bounds([30, 31, 99.5], *args)
