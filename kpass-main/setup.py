from setuptools import setup, find_packages

setup(
    name="kpass",
    version="1.3.0",
    description="Advanced password generator and strength analyzer CLI tool",
    author="Vikas Singh",
    author_email="vikassingh02345@gmail.com",
    packages=find_packages(),
    install_requires=[
        "colorama>=0.4.6",
        "reportlab>=4.0.0",
    ],
    entry_points={
        "console_scripts": [
            "kpass=kpass.cli:main",
        ],
    },
    python_requires=">=3.8",
)