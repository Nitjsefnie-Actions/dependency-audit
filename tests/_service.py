"""A stand-in for the two services findings.py asks."""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Service(ThreadingHTTPServer):
    """osv.dev and o/r's issues on GitHub, over a real socket, two issues a page.

    ``osv`` maps an identifier to its record, or is the status of every answer.
    ``refuse`` maps a method to the statuses its first calls get. ``beside`` are
    the issues another run files while this one files its first.
    """
    def __init__(self, osv=None, issues=(), refuse=None, beside=()):
        super().__init__(('127.0.0.1', 0), type('Bound', (_Answer,), {'service': self}))
        self.osv, self.refuse, self.beside = osv or {}, refuse or {}, list(beside)
        self.issues, self.writes, self.tokens = list(issues), [], set()
        self.url = f'http://127.0.0.1:{self.server_port}'
        threading.Thread(target=self.serve_forever, args=(0.01,), daemon=True).start()


class _Answer(BaseHTTPRequestHandler):
    service: Service

    def answer(self, status, body=None, link=''):
        self.send_response(status)
        if status != 403:
            self.send_header('Retry-After', '0')
        self.send_header('Link', link)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_GET(self):
        service, (path, _, query) = self.service, self.path.partition('?')
        if path.startswith('/osv/'):
            if isinstance(service.osv, int):
                return self.answer(service.osv)
            found = service.osv.get(path[5:])
            return self.answer(200 if found else 404, found)
        assert path == '/repos/o/r/issues' and 'state=open' in query, self.path
        service.tokens.add(self.headers['Authorization'])
        if service.refuse.get('GET'):
            return self.answer(service.refuse['GET'].pop(0))
        page = int((re.findall(r'&page=(\d+)', query) or [1])[0])
        shown = [issue for issue in service.issues if issue.get('state') != 'closed']
        more = f'<{service.url}/repos/o/r/issues?state=open&page={page + 1}>; rel="next"'
        return self.answer(200, shown[page * 2 - 2:page * 2], more if shown[page * 2:] else '')

    def do_POST(self):
        service, path = self.service, self.path
        data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if service.refuse.get(self.command):
            return self.answer(service.refuse[self.command].pop(0))
        service.writes.append((self.command, path.removeprefix('/repos/o/r/issues'), data))
        if path == '/repos/o/r/issues':
            service.issues += service.beside
            service.beside = []
            data = {'number': 100 + len(service.issues), **data}
            service.issues.append(data)
        elif self.command == 'PATCH':
            next(issue for issue in service.issues
                 if issue['number'] == int(path.split('/')[-1])).update(data)
        return self.answer(201, data)

    do_PATCH = do_POST

    def log_message(self, *_):  # pylint: disable=arguments-differ
        pass
