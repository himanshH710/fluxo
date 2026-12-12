import time


def make_event(type_: str, host: str, data: dict, ts: float | None = None) -> dict:
    return {"ts": ts if ts is not None else time.time(), "type": type_, "host": host, "data": data}
