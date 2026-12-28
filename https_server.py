"""One web server on ONE fixed port, with HTTPS (cheroot). Used by the web page (web.py):

- one port only, bound with SO_EXCLUSIVEADDRUSE: no other program may share or take over the port (NM-SEC-01);
- HTTPS with the app's self-signed certificate, TLS 1.2 or newer (NM-SEC-02);
- a dropped TLS connection never stops the server in the windowed .exe (which has no console).
"""
import socket, ssl, sys, threading

import tls_cert


def make(app, host, port, https, cert_file, key_file, name):
    """Builds the server and binds the port now. Returns (server, problem):
    problem is None, ("cheroot", ""), ("https", reason) or ("busy", "")."""
    try:
        from cheroot import wsgi
        from cheroot.ssl.builtin import BuiltinSSLAdapter
    except ImportError:
        return None, ("cheroot", "")

    class Server(wsgi.Server):
        def error_log(self, msg="", level=20, traceback=False):
            # cheroot writes these to sys.stderr, which does not exist in the windowed .exe: a dropped TLS
            # connection (for example a browser that refused the certificate) would then stop the page.
            try:
                if sys.stderr is not None:
                    sys.stderr.write(f"{msg}\n")
            except Exception:
                pass

        @classmethod
        def prepare_socket(cls, *a, **kw):
            sock = super().prepare_socket(*a, **kw)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)   # no other program may share or take over the port
            return sock

    server = Server((host, port), app, numthreads=8, server_name=name,
                    request_queue_size=64)              # a browser asks for all files of the page at once
    if https:
        try:
            tls_cert.ensure_certificate(cert_file, key_file)
            adapter = BuiltinSSLAdapter(cert_file, key_file)
            adapter.context.minimum_version = ssl.TLSVersion.TLSv1_2
            server.ssl_adapter = adapter
        except Exception as e:
            return None, ("https", str(e))
    try:
        server.prepare()                                  # binds the port now
    except OSError:
        return None, ("busy", "")
    return server, None


def serve(server, name):
    threading.Thread(target=server.serve, daemon=True, name=name).start()
