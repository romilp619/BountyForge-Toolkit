#!/usr/bin/env python3
"""
BountyForge v2.3 - Run as a package or directory.

Usage:
    python3 -m bountyforge [args]
    python3 bountyforge [args]
"""
import os
import sys

# When executed as `python3 bountyforge`, Python puts the package directory on
# sys.path. Add the parent so `from bountyforge...` resolves normally.
package_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(package_dir)
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)

from bountyforge.cli import main


if __name__ == "__main__":
    main()
