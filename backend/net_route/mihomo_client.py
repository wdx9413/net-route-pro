"""Small HTTP adapter for the local Mihomo controller."""
import json
import urllib.request


class MihomoClient:
    def request(self, controller_port, secret, route, data=None, method=None, timeout=4):
        request = urllib.request.Request(
            'http://127.0.0.1:' + str(controller_port) + route,
            data=None if data is None else json.dumps(data).encode(),
            method=method,
            headers={'Authorization': 'Bearer ' + secret, 'Content-Type': 'application/json'},
        )
        return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=timeout)
