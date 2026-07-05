#!/usr/bin/env python3
"""
JSHunter v2.3 - Interactive Recon Pipeline

Usage:
    python3 jshunter.py

The tool interactively guides authorized testing through directory setup,
subdomain discovery, live host probing, URL gathering, endpoint triage,
JavaScript analysis, reporting, and methodology recommendations.
"""

import os
import sys

# Add parent directory to path so we can import the package.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from jshunter.cli import main


if __name__ == "__main__":
    main()
