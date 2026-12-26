"""Periodic missing-evidence detection independent of inbound monitor traffic."""
from threading import Event, Thread


class TimeoutSweeper:
    def __init__(self, store, on_finding, interval_seconds: float = 1.0):
        if interval_seconds <= 0:
            raise ValueError("sweep interval must be positive")
        self.store = store
        self.on_finding = on_finding
        self.interval_seconds = float(interval_seconds)
        self._stop = Event()
        self._thread = None

    def run_once(self, now=None):
        expired = self.store.sweep_timeouts(now=now)
        for operation_id in expired:
            status = self.store.status(operation_id)
            try:
                self.on_finding(status)
            except Exception:
                # A containment delivery failure must not kill future sweeps.
                continue
        return expired

    def _run(self):
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception:
                # Database or transient service errors are retried next interval.
                pass
            self._stop.wait(self.interval_seconds)

    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = Thread(target=self._run, name="ztaef-monitor-timeout-sweeper",
                              daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
