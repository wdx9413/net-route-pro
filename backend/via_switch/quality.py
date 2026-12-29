"""Opt-in failover for a bounded, explicit pool of same-outlet nodes."""
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import time
from urllib.parse import quote, urlencode

from .performance import percentile

PROBE = urlencode(dict(url='https://www.gstatic.com/generate_204', timeout=4000, expected=204))
ERRORS = (OSError, http.client.HTTPException, ValueError, KeyError, TypeError)


def score(history):
    good = [n for n in history if n]
    if not good:
        return float('inf')
    median = percentile(good, .5)
    return .6 * median + .4 * percentile(good, .95) + 3000 * (1 - len(good) / len(history))


class Selector:
    def __init__(self):
        self.history = defaultdict(lambda: deque(maxlen=12))
        self.changed = {}

    def select(self, group, request, log, allowed):
        route = '/proxies/' + quote(group, safe='')
        with request(route) as response:
            state = json.load(response)
        members = state['all']
        current = state['now']
        prefix = group.removeprefix('SUB::managed-') + ':n'
        if (state['type'] != 'Selector' or members != allowed or not 2 <= len(members) <= 8 or current not in members
                or any(not m.startswith(prefix) for m in members)):
            return

        def measure(member):
            try:
                with request('/proxies/' + quote(member, safe='') + '/delay?' + PROBE, timeout=5) as result:
                    delay = json.load(result)['delay']
                    return delay if type(delay) is int and delay > 0 else 0
            except ERRORS:
                return 0

        with ThreadPoolExecutor(max_workers=4) as pool:
            for member, delay in zip(members, pool.map(measure, members)):
                self.history[member].append(delay)
        now = time.monotonic()
        best = min((m for m in members if self.history[m][-1]), key=lambda m: score(self.history[m]), default=None)
        if not best or best == current:
            return
        recent = list(self.history[current])
        down = recent[-2:] == [0, 0]
        faster = (len(recent) >= 3 and score(self.history[best]) + 100 < score(recent)
                  and now - self.changed.get(group, -600) >= 600)
        if not (down or faster):
            return
        with request(route) as response:
            latest = json.load(response)
        if latest['now'] != current or latest['all'] != members:
            return
        with request(route, {'name': best}, 'PUT'):
            pass
        with request(route) as response:
            if json.load(response)['now'] != best:
                raise ValueError('节点切换未确认')
        self.changed[group] = now
        log.write('node_switch', reason='unavailable' if down else 'quality', candidates=len(members))
