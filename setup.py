from setuptools import setup, find_packages

setup(
    name="webrecon",
    version="1.0.0",
    packages=find_packages(),
    entry_points={
        "console_scripts": [
            "webrecon=recon.cli:app",
            "recon=recon.cli:app",
        ],
    },
)
