"""Optional explanation layer. The LLM explains rule-based findings; it never classifies."""

from .advisor import Advisor, OllamaAdvisor, TemplateAdvisor, get_advisor

__all__ = ["Advisor", "OllamaAdvisor", "TemplateAdvisor", "get_advisor"]
