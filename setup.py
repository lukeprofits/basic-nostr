from setuptools import setup

setup(
    name='basic-nostr',
    version='1.4.0',
    author="Luke Profits",
    description="An intentionally tiny Nostr library for Python: Keys, DMs, Posts, & Products.",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    url="https://github.com/lukeprofits/basic-nostr",
    packages=['basic_nostr'],
    package_dir={'basic_nostr': 'src/basic_nostr'},
    install_requires=[
        'websockets>=15,<20',
        'cryptography>=42',
        'certifi',
    ],
    extras_require={
        # routing relay connections through a proxy (e.g. Tor SOCKS5);
        # websockets>=15 is where connect() grew native proxy= support
        'proxy': ['python-socks[asyncio]>=2.4,<4'],
    },
    python_requires='>=3.10',  # 3.9 is end-of-life and no longer testable on CI
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
)
