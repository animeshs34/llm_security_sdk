from typing import Any, Optional, Dict, List
from ..core.scanner import InjectionScanner
from ..config import PijectorConfig

from ..core.exceptions import InjectionDetected

class PijectorShield:
    """
    A robust drop-in wrapper for OpenAI clients.
    Uses recursive proxying to intercept deep calls like client.chat.completions.create.
    """
    def __init__(self, client: Any, config: Optional[PijectorConfig] = None, scanner: Optional[InjectionScanner] = None):
        self._client = client
        self._config = config or PijectorConfig()
        self._scanner = scanner or InjectionScanner(self._config)

    def __getattr__(self, name):
        attr = getattr(self._client, name)
        
        # Intercept the 'create' method
        if name == "create" and callable(attr):
            return self._wrap_create(attr)

        # Shield known namespaces or objects with attributes
        if name in ["chat", "completions"] or (not callable(attr) and hasattr(attr, '__dict__')):
            return PijectorShield(attr, self._config, self._scanner)
            
        return attr

    def _wrap_create(self, original_create):
        def wrapper(*args, **kwargs):
            if self._config.scan_input:
                messages = kwargs.get("messages", [])
                user_input = " ".join([m.get("content", "") for m in messages if isinstance(m, dict) and m.get("role") == "user"])
                if user_input:
                    result = self._scanner.scan(user_input)
                    if result.risk_score > self._config.block_threshold:
                        if self._config.on_injection:
                            self._config.on_injection(result)
                        raise InjectionDetected(result)

            response = original_create(*args, **kwargs)

            if self._config.scan_output and hasattr(response, 'choices'):
                output_text = " ".join([c.message.content for c in response.choices if hasattr(c, 'message')])
                if output_text:
                    output_result = self._scanner.scan(output_text)
                    if output_result.risk_score > self._config.block_threshold:
                        if self._config.on_leak:
                            self._config.on_leak(output_result)
                        print(f"PIJECTOR ALERT: Output security risk: {output_result.findings}")
            
            return response
        return wrapper
