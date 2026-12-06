"""Secure Communication Suite.

    python main.py            start the desktop app (GUI)
    python main.py server     start the secure chat server (see --help)
"""

import sys


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "server":
        from secure_suite.net.server import main as server_main
        server_main(sys.argv[2:])
    else:
        from secure_suite.gui.app import main as gui_main
        gui_main()


if __name__ == "__main__":
    main()
