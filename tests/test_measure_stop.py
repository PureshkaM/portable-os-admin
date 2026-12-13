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
