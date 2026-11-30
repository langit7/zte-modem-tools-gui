"""Optional SSH integration check; requires Python with paramiko. Loopback only."""
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time

import paramiko


class Server(paramiko.ServerInterface):
    def check_auth_password(self, username, password):
        return (paramiko.AUTH_SUCCESSFUL if (username, password) == ("temp", "secret")
                else paramiko.AUTH_FAILED)

    def get_allowed_auths(self, username):
        return "password"


def serve(connection, key):
    transport = paramiko.Transport(connection)
    try:
        transport.add_server_key(key)
        transport.start_server(server=Server())
        while transport.is_active():
            time.sleep(0.05)
    except (EOFError, OSError, paramiko.SSHException):
        pass  # Expected when the client rejects the changed host key.
    finally:
        transport.close()


def main():
    keys = [paramiko.RSAKey.generate(2048), paramiko.RSAKey.generate(2048)]
    with socket.socket() as listener, tempfile.TemporaryDirectory() as temporary:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(40)
        port = listener.getsockname()[1]

        def accept():
            for index in range(3):
                connection, _ = listener.accept()
                threading.Thread(target=serve, args=(connection, keys[index == 2]), daemon=True).start()

        worker = threading.Thread(target=accept, daemon=True)
        worker.start()
        assembly = pathlib.Path(sys.argv[1]).resolve()
        result = subprocess.run(["dotnet", str(assembly), "--ssh-local", str(port),
                                 str(pathlib.Path(temporary) / "hosts.json")], timeout=40)
        return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
