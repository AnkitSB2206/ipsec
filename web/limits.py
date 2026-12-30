"""Rate limits and the store for finished reports. Both live in memory only.

They belong to one server process. Do not run the app with several workers.
"""

import ipaddress
import secrets
import time
from collections import Counter, OrderedDict, deque


class RateLimit:
    """Allow each client a number of requests per window of time."""

    def __init__(self, requests, seconds, clock=time.monotonic, max_clients=10_000):
        self.requests, self.seconds, self.clock = requests, seconds, clock
        self.max_clients = max_clients
        self.clients = OrderedDict()  # client -> times of its requests, longest unseen first

    def allow(self, address):
        now = self.clock()
        client = client_key(address)
        times = self.clients.setdefault(client, deque())
        self.clients.move_to_end(client)
        while len(self.clients) > self.max_clients:
            self.clients.popitem(last=False)
        while times and times[0] <= now - self.seconds:
            times.popleft()
        if len(times) >= self.requests:
            return False
        times.append(now)
        return True


def client_key(address):
    """One IPv6 user usually has a whole /64 network, so count that as one client."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address
    return str(ipaddress.ip_network((ip, 64), strict=False)) if ip.version == 6 else address


class UploadSlots:
    """Limit the uploads in progress, in total and for each client, because each needs memory."""

    def __init__(self, total, per_client):
        self.total, self.per_client = total, per_client
        self.active = Counter()

    def take(self, address):
        client = client_key(address)
        if self.active.total() >= self.total or self.active[client] >= self.per_client:
            return False
        self.active[client] += 1
        return True

    def give_back(self, address):
        client = client_key(address)
        self.active[client] -= 1
        if not self.active[client]:
            del self.active[client]


class ReportStore:
    """Keep finished reports for a short time, under an address that cannot be guessed."""

    def __init__(self, seconds, max_reports, clock=time.monotonic):
        self.seconds, self.max_reports, self.clock = seconds, max_reports, clock
        self.reports = OrderedDict()  # key -> (time added, value), oldest first

    def expire(self):
        while self.reports:
            added, _ = next(iter(self.reports.values()))
            if added > self.clock() - self.seconds and len(self.reports) <= self.max_reports:
                break
            self.reports.popitem(last=False)

    def add(self, value):
        key = secrets.token_urlsafe(24)
        self.reports[key] = (self.clock(), value)
        self.expire()
        return key

    def get(self, key):
        self.expire()
        return self.reports.get(key, (None, None))[1]
