"""
Which program owns each connection (live captures only).

Windows knows which process opened every TCP/UDP socket; psutil asks it (about 1.5 ms for ~100 sockets). A
background thread refreshes a table  (tcp|udp, local port) -> process  every POLL seconds, and the analyzer
looks up each packet's local port in it. Entries are kept for KEEP seconds after the socket disappears, so the
last packets of a closed connection (FIN, RST) still get a name.

Limits: a connection that opens and closes between two refreshes can be missed (the analyzer refreshes once
on a miss, at most every MISS_REFRESH seconds, which catches most new connections at their first packet).
Saved .pcap files carry no process information.
"""
import socket
import threading
import time

POLL = 0.25
KEEP = 120.0
MISS_REFRESH = 0.05


class ProcessMap:
    def __init__(self, provider=None, namer=None, clock=time.monotonic):
        self.provider = provider or _psutil_connections
        self.namer = namer or _process_name
        self.clock = clock
        self.ports = {}                     # (proto, port) -> (pid, last seen)
        self.names = {}                     # pid -> name
        self.last_refresh = -1e9
        self.lookups = self.hits = 0
        self._stop = threading.Event()
        self._thread = None
        self._lock = threading.Lock()       # refresh can run on the poller and the capture thread

    # ---- table ----
    def refresh(self):
        with self._lock:
            now = self.clock()
            self.last_refresh = now
            try:
                conns = self.provider()
            except Exception:
                return                       # e.g. a transient OS error: keep the old table
            for c in conns:
                if not c.laddr or not c.pid:
                    continue
                proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
                self.ports[(proto, c.laddr.port)] = (c.pid, now)
            for key in [k for k, (_, seen) in self.ports.items() if now - seen > KEEP]:
                self.ports.pop(key, None)

    def lookup(self, proto, port, refresh_on_miss=False):
        """Process name for a local port, or ''."""
        self.lookups += 1
        entry = self.ports.get((proto, port))
        if entry is None and refresh_on_miss and self.clock() - self.last_refresh >= MISS_REFRESH:
            self.refresh()
            entry = self.ports.get((proto, port))
        if entry is None:
            return ""
        self.hits += 1
        pid = entry[0]
        if pid not in self.names:
            self.names[pid] = self.namer(pid)
        return self.names[pid]

    # ---- background polling ----
    def start(self):
        self.refresh()
        self._thread = threading.Thread(target=self._run, name="process-map", daemon=True)
        self._thread.start()
        return self

    def _run(self):
        while not self._stop.wait(POLL):
            self.refresh()

    def stop(self):
        self._stop.set()


def _psutil_connections():
    import psutil
    return psutil.net_connections(kind="inet")


def _process_name(pid):
    if pid == 4:
        return "System"
    try:
        import psutil
        return psutil.Process(pid).name()
    except Exception:                        # exited already, or access denied
        return f"pid {pid}"


def start_if_possible(log=print):
    """A running ProcessMap, or None (with a note) when psutil cannot list connections here."""
    try:
        return ProcessMap().start()
    except Exception as e:
        log(f"Process names disabled: {type(e).__name__}: {e}")
        return None
