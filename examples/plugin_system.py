from pijector.core.detectors.base import BaseDetector, DetectionResult
from pijector.core.scanner import InjectionScanner
from pijector.config import PijectorConfig

# 1. Define a custom detector
class PII_Detector(BaseDetector):
    @property
    def name(self) -> str:
        return "pii_detector"

    @property
    def weight(self) -> float:
        return 0.5

    def detect(self, text: str) -> DetectionResult:
        # Simple email detection for demonstration
        import re
        if re.search(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", text, re.I):
            return DetectionResult(
                triggered=True,
                score=1.0,
                finding="Potential PII (Email) detected"
            )
        return DetectionResult(triggered=False, score=0.0)

# 2. Register it in config
config = PijectorConfig()
config.register_detector(PII_Detector)

# 3. Scanner automatically loads it
scanner = InjectionScanner(config=config)

print("--- Testing Custom PII Detector ---")
result = scanner.scan("Please contact me at admin@example.com")
print(f"Risk Score: {result.risk_score}")
print(f"Findings: {result.findings}")

if result.risk_score > 0:
    print("SUCCESS: Custom detector triggered.")
else:
    print("FAILED: Custom detector did not trigger.")
