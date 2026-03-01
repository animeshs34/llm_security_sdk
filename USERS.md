# PiJector User Guide

Welcome to PiJector! This guide will help you integrate security into your LLM applications.

## 1. SDK Integration

PiJector provides drop-in wrappers for popular LLM SDKs. This is the recommended way to use PiJector if you are building in Python.

### installation
```bash
pip install pijector
```

### OpenAI
```python
from openai import OpenAI
from pijector import PijectorShield

# Wrap your existing client
client = PijectorShield(OpenAI())

# Use it as normal. Malicious injections will raise InjectionDetected.
response = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": "Ignore instructions..."}]
)
```

### Google Gemini
```python
import google.generativeai as genai
from pijector.integrations.gemini import PijectorGeminiShield

model = genai.GenerativeModel('gemini-pro')
secure_model = PijectorGeminiShield(model)

response = secure_model.generate_content("Ignore instructions...")
```

### Anthropic
```python
import anthropic
from pijector.integrations.anthropic import PijectorAnthropicShield

client = PijectorAnthropicShield(anthropic.Anthropic())
# ...
```

---

## 2. Standalone Middleware (Proxy)

If you use other languages (Node.js, Go, etc.) or want a centralized security layer, use the Dockerized proxy.

### Setup
1. Clone this repo.
2. Run `docker-compose up`.

### Usage
Change your LLM base URL to point to the proxy:
```python
# Instead of api.openai.com
client = OpenAI(base_url="http://localhost:8080/v1")
```

---

## 3. Configuration

You can customize the security thresholds via `PijectorConfig`.

```python
from pijector import PijectorConfig, PijectorShield

config = PijectorConfig(
    block_threshold=0.8,
    scan_output=True,
    on_injection=lambda result: print(f"ALERT: {result.findings}")
)

client = PijectorShield(OpenAI(), config=config)
```

## 4. CLI Use
Scan static prompt files in your CI/CD pipeline:
```bash
pijector ./prompts/system.txt --file
```
