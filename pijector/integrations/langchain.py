from typing import Any, Dict, List, Optional
from langchain.callbacks.base import BaseCallbackHandler
from langchain.schema import LLMResult
from ..core.scanner import InjectionScanner
from ..config import PijectorConfig

class PijectorCallbackHandler(BaseCallbackHandler):
    """
    A LangChain-native callback handler for PiJector.
    """
    def __init__(self, config: Optional[PijectorConfig] = None):
        self.config = config or PijectorConfig()
        self.scanner = InjectionScanner(self.config)

    def on_llm_start(
        self, serialized: Dict[str, Any], prompts: List[str], **kwargs: Any
    ) -> Any:
        """Scan inputs before they are sent to the LLM."""
        if self.config.scan_input:
            for prompt in prompts:
                result = self.scanner.scan(prompt)
                if result.risk_score > self.config.block_threshold:
                    raise ValueError(f"PiJector: Security violation: {result.findings}")

    def on_llm_end(self, response: LLMResult, **kwargs: Any) -> Any:
        """Scan LLM output for risks."""
        if self.config.scan_output:
            for generation_list in response.generations:
                for generation in generation_list:
                    result = self.scanner.scan(generation.text)
                    if result.risk_score > self.config.block_threshold:
                        print(f"PIJECTOR ALERT: Output security risk: {result.findings}")
