"""Fail closed for Python network/process attempts during local replay; setup excluded."""

import sys


class OfflineGuard:
    def __init__(self):
        self.attempts = []
        self.active = False
        sys.addaudithook(self.audit)

    def audit(self, event, args):
        if self.active and (
            event
            in {
                'socket.connect',
                'socket.connect_ex',
                'socket.getaddrinfo',
                'socket.sendto',
                'socket.sendmsg',
                'subprocess.Popen',
                'os.system',
                'os.posix_spawn',
            }
        ):
            self.attempts.append({'event': event, 'args': repr(args)[:250]})
            raise RuntimeError('Offline replay forbids ' + event)

    def __enter__(self):
        self.active = True
        return self

    def __exit__(self, *args):
        self.active = False
