from typing import Any

class PijectorError(Exception):
    """Base exception for all PiJector errors."""
    pass

class InjectionDetected(PijectorError):
    """Raised when a security injection is detected."""
    def __init__(self, result: Any):
        self.result = result
        super().__init__(f"PiJector: Security violation detected. Severity: {result.severity}")
