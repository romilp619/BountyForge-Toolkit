#!/usr/bin/env python3
"""BountyForge v2.3 - Authorized Bug Bounty JS Analysis Pipeline"""

from setuptools import setup, find_packages

setup(
    name="bountyforge",
    version="2.3.0",
    description="Authorized bug bounty recon and JavaScript analysis pipeline",
    author="Romil",
    packages=find_packages(),
    python_requires=">=3.8",
    install_requires=[
        "requests>=2.28.0",
        "colorama>=0.4.6",
        "beautifulsoup4>=4.12.0",
        "tldextract>=3.4.0",
        "jsbeautifier>=1.14.0",
    ],
    extras_require={
        "full": [
            "rich>=13.0.0",
            "jsbeautifier>=1.14.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "bountyforge=bountyforge.cli:main",
        ],
    },
)
