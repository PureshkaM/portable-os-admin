"""Оценка Н5 по двум независимым рядам наблюдений, время в секундах."""
import json
import math
import sys


def measure(samples, *, origin, error, step, limit):
    """Ряды [время, результат]. False — проба проведена и обмен отсутствовал."""
    if not all(type(v) in (float, int) and math.isfinite(v) for v in (origin, error, step, limit)):
        raise ValueError("Нужны конечные отметки времени")
    if min(step, limit) <= 0 or error < 0:
        raise ValueError("Недопустимый шаг или погрешность")
    report = {"result": "не подтверждено"}
    for direction in ("input", "frames"):
        series = samples.get(direction, [])
        if not series or any(type(t) not in (int, float) or not math.isfinite(t) or type(ok) is not bool
                             for t, ok in series):
            return report
        if any(not 0 < b[0]-a[0] <= step + 1e-6 for a, b in zip(series, series[1:])):
            return report
        last = max((i for i, (_, ok) in enumerate(series) if ok), default=-1)
        if (last < 0 or last + 2 >= len(series) or series[0][0] > origin + step
                or series[-1][0] < origin + limit + error or series[last + 1][0] < origin):
            return report
        report[direction] = dict(last=series[last][0], next=series[last+1][0],
                                 upper=series[last+1][0] - origin + error)
    report["upper"] = max(report[d]["upper"] for d in ("input", "frames"))
    report["result"] = "в пределах" if report["upper"] <= limit else "превышение верхней границы"
    return report


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as file:
        data = json.load(file)
    mode = data["origin_type"]
    limit = {"decision_saved": 60, "last_grant": 300}[mode]
    result = measure(data["samples"], origin=data[mode], error=data["error"], step=data["step"], limit=limit)
    print(json.dumps({**result, "limit": limit, "received": data.get("received")}, ensure_ascii=False))
