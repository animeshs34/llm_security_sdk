# Shipping & Distribution Guide

This guide explains how to distribute **PiJector** as a Python library or deploy it as a standalone security middleware.

## 1. Shipping as a Library (PyPI)

To publish PiJector so others can `pip install pijector`:

### Prerequisites
- Install `build` and `twine`:
  ```bash
  pip install build twine
  ```

### Build & Publish
1. **Generate distributions**:
   ```bash
   python3 -m build
   ```
   This creates `dist/` containing `.tar.gz` and `.whl` files.

2. **Upload to PyPI**:
   ```bash
   python3 -m twine upload dist/*
   ```
   *(Requires a PyPI account and API token)*

3. **Install from PyPI**:
   ```bash
   pip install pijector
   ```

---

## 2. Shipping as Standalone Middleware (Docker)

To run PiJector as a language-agnostic proxy service:

### Build Docker Image
```bash
docker build -t pijector-proxy -f pijector/proxy/Dockerfile .
```

### Run Middleware
```bash
docker run -p 8080:8080 \
  -e LLM_BASE_URL=https://api.openai.com/v1 \
  pijector-proxy
```

### Usage
Point any OpenAI-compatible SDK to your new middleware:
```python
# Before
client = OpenAI(base_url="https://api.openai.com/v1")

# After (using PiJector Middleware)
client = OpenAI(base_url="http://localhost:8080/v1")
```

---

## 3. Shipping in CI/CD (GitHub Actions)

Use the CLI for pre-deployment checks:
```yaml
- name: Scan Prompts
  run: |
    pip install .
    pijector ./prompts/system_prompt.txt --file
```
