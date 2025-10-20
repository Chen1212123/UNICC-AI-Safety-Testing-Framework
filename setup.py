"""
UNICC AI Safety Testing Framework
安装配置文件
"""
from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="unicc-ai-safety-framework",
    version="1.0.0",
    author="UNICC AI Safety Team",
    author_email="ai-safety@unicc.org",
    description="UNICC AI Safety Testing Framework - 联合国国际计算中心AI安全测试框架",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/unicc/ai-safety-framework",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: Science/Research",
        "Topic :: Scientific/Engineering :: Artificial Intelligence",
        "Topic :: Security",
        "License :: OSI Approved :: Apache Software License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
    ],
    python_requires=">=3.9",
    install_requires=[
        "numpy>=1.21.0",
        "pandas>=1.3.0",
        "pydantic>=2.0.0",
        "requests>=2.26.0",
        "jinja2>=3.0.0",
        "pytest>=7.0.0",
        "pytest-asyncio>=0.21.0",
        "pyyaml>=6.0",
        "jsonschema>=4.0.0",
        "cryptography>=41.0.0",
        "python-dotenv>=1.0.0",
        "tqdm>=4.65.0",
        "matplotlib>=3.5.0",
        "seaborn>=0.12.0",
    ],
    extras_require={
        "dev": [
            "black>=23.0.0",
            "flake8>=6.0.0",
            "mypy>=1.0.0",
            "pytest-cov>=4.0.0",
            "sphinx>=6.0.0",
        ],
        "langchain": [
            "langchain>=0.1.0",
            "langchain-core>=0.1.0",
            "langchain-openai>=0.0.5",
        ],
        "cloud": [
            "boto3>=1.26.0",  # AWS
            "azure-identity>=1.12.0",  # Azure
            "azure-keyvault-secrets>=4.7.0",
            "google-cloud-secret-manager>=2.16.0",  # GCP
        ],
    },
    entry_points={
        "console_scripts": [
            "unicc-safety=unicc_safety.cli:main",
            "unicc-test=unicc_safety.test_runner:main",
            "unicc-report=unicc_safety.report_generator:main",
        ],
    },
)
