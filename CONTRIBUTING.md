# Contributing to PiJector

We love contributions! Since PiJector is in **BETA**, your help is crucial for hardening the security layer.

## How to Contribute

### 1. Report Bugs
Open an issue on GitHub with a clear description and steps to reproduce.

### 2. New Detectors
We welcome new detection logic!
- Create a new class in `pijector/core/detectors/`.
- Inherit from `BaseDetector`.
- Submit a PR.

### 3. Local Development
1. Clone the repo.
2. Create a virtual environment: `python3 -m venv .venv`.
3. Install dev dependencies: `pip install -e ".[dev]"`.
4. Run tests: `pytest`.

## Security
If you find a bypass for our detectors, please email the maintainers directly instead of opening a public issue.
