"""Thread-safe Prometheus text-format metrics for polo-ai."""

from __future__ import annotations

import threading
import time
from collections import defaultdict


class MetricsRegistry:
    """Minimal, dependency-free Prometheus exposition metrics registry."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started_at = time.monotonic()
        self._counters: dict[str, int] = defaultdict(int)
        self._labeled_counters: dict[tuple[str, tuple[tuple[str, str], ...]], int] = defaultdict(int)

    def inc(self, name: str, amount: int = 1, labels: dict[str, str] | None = None) -> None:
        with self._lock:
            if labels:
                key = (name, tuple(sorted(labels.items())))
                self._labeled_counters[key] += amount
            else:
                self._counters[name] += amount

    def uptime_seconds(self) -> float:
        return round(time.monotonic() - self._started_at, 3)

    def render_prometheus(self) -> str:
        lines: list[str] = [
            "# HELP polo_ai_uptime_seconds Process uptime in seconds.",
            "# TYPE polo_ai_uptime_seconds gauge",
            f"polo_ai_uptime_seconds {self.uptime_seconds():.3f}",
        ]
        with self._lock:
            for name in sorted(self._counters):
                lines.append(f"# TYPE {name} counter")
                lines.append(f"{name} {self._counters[name]}")
            emitted_headers: set[str] = set()
            for (name, label_items), value in sorted(self._labeled_counters.items()):
                if name not in emitted_headers:
                    lines.append(f"# TYPE {name} counter")
                    emitted_headers.add(name)
                label_str = ",".join(
                    f'{k}="{v.replace(chr(34), "")}"' for k, v in label_items
                )
                lines.append(f"{name}{{{label_str}}} {value}")
        return "\n".join(lines) + "\n"
