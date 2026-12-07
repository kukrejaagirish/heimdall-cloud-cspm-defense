from setuptools import setup, find_packages

setup(
    name="heimdall-cloud-cspm-defense",
    version="1.0.0",
    description="HEIMDALL - Autonomous Multi-Cloud CSPM, Misconfiguration & Terraform IaC Drift Defense Engine",
    author="Mr. Girish Ramesh Kukreja",
    author_email="kukrejaagirish@gmail.com",
    packages=find_packages(),
    python_requires=">=3.10",
    entry_points={
        "console_scripts": [
            "heimdall=heimdall.cli:main",
        ],
    },
)
