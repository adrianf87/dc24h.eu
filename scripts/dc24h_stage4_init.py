#!/usr/bin/env python3
"""Fixed wrapper for the Stage IV Node bootstrap helper."""
import os
import sys


def main() -> None:
    node = "/opt/dc24h/node24/bin/node"
    os.execv(node, [node, "/opt/dc24h/webadmin/dist/stage4-init.mjs", *sys.argv[1:]])


if __name__ == "__main__":
    main()
