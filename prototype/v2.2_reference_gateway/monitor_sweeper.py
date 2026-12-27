"""Periodic missing-evidence detection and durable containment delivery retries."""
from threading import Event, Thread


class TimeoutSweeper:
    def __init__(self, store, on_finding, interval_seconds: float = 1.0,
                 on_experience=None):
        if interval_seconds <= 0:
            raise ValueError("sweep interval must be positive")
        self.store = store
        self.on_finding = on_finding
        self.on_experience = on_experience
        self.worker_id = f"monitor-sweeper-{id(self)}"
        self.interval_seconds = float(interval_seconds)
        self._stop = Event()
        self._thread = None

    def run_once(self, now=None):
        expired = self.store.sweep_timeouts(now=now)
        # Process the durable outbox on every pass, not only on the pass that
        # first detects a finding. Failed or unconfirmed delivery stays pending.
        pending = self.store.pending_containments()
        attempted = []
        for item in pending:
            status = self.store.status(item["operation_id"])
            try:
                result = self.on_finding(status)
            except Exception:
                result = "DELIVERY_FAILED"
            self.store.record_containment_attempt(
                item["operation_id"], result, now=now
            )
            attempted.append({"operation_id": item["operation_id"], "result": result})
        experience_attempts = []
        if self.on_experience is not None:
            claim = getattr(self.store, "claim_experience_validations", None)
            if claim is not None:
                experience_items = claim(self.worker_id, now=now)
            else:
                # Compatibility for external store adapters; production stores
                # implement atomic leases and bounded retry scheduling.
                experience_items = self.store.pending_experience_validations()
            for item in experience_items:
                status = self.store.status(item["operation_id"])
                try:
                    result = self.on_experience(status, item["event"])
                except Exception:
                    result = "PENDING_RETRY"
                self.store.record_experience_validation_attempt(
                    item["operation_id"], result, now=now,
                    worker_id=self.worker_id if claim is not None else None,
                )
                experience_attempts.append({
                    "operation_id": item["operation_id"], "result": result
                })
        return {"expired": expired, "containment_attempts": attempted,
                "experience_validation_attempts": experience_attempts}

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
