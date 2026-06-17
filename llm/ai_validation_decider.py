"""
AI Validation Decider

This module provides an AI-powered decision maker that determines whether
dynamic verification should be performed for each vulnerability finding.

Key features:
- AI-based decision making using LLM
- Rule-based fallback for when LLM is unavailable
- Support for multiple verification strategies (harness, direct, skip)
- Confidence scoring for decisions
"""

import logging
from typing import Dict, Any, Optional
from audit_core.models import RawFinding, CodeUnit

logger = logging.getLogger(__name__)


class AIValidationDecider:
    """
    AI-powered validator that decides whether to perform dynamic verification.
    
    This decider uses LLM to intelligently determine if a vulnerability
    finding should be dynamically verified, considering factors like:
    - Vulnerability type
    - Severity level
    - Confidence score
    - Code context
    
    Falls back to rule-based decisions when LLM is unavailable.
    """
    
    def __init__(self, llm_client=None):
        """
        Initialize the decider.
        
        Args:
            llm_client: Optional LLM client for AI-based decisions.
                        If None, uses rule-based fallback.
        """
        self._llm_client = llm_client
        self._llm_enabled = llm_client is not None
    
    def set_llm_client(self, llm_client):
        """Set or update the LLM client."""
        self._llm_client = llm_client
        self._llm_enabled = llm_client is not None
    
    def should_validate(
        self,
        finding: RawFinding,
        code_unit: Optional[CodeUnit] = None
    ) -> Dict[str, Any]:
        """
        Decide whether to perform dynamic verification for a finding.
        
        Args:
            finding: The vulnerability finding to evaluate
            code_unit: Optional code unit for additional context
        
        Returns:
            Dictionary with decision information:
            {
                "should_validate": bool,      # Whether to validate
                "confidence": float,          # 0.0-1.0 confidence in decision
                "reason": str,                # Human-readable reason
                "strategy": str,              # "harness", "direct", or "skip"
                "source": str                 # "ai" or "rules"
            }
        """
        if self._llm_enabled:
            try:
                return self._ai_decision(finding, code_unit)
            except Exception as e:
                logger.warning(f"AI decision failed, falling back to rules: {e}")
        
        return self._rule_based_decision(finding)
    
    def _ai_decision(
        self,
        finding: RawFinding,
        code_unit: Optional[CodeUnit] = None
    ) -> Dict[str, Any]:
        """
        Use LLM to make the validation decision.
        
        Args:
            finding: The vulnerability finding
            code_unit: Optional code unit for context
        
        Returns:
            Decision dictionary
        """
        code_snippet = ""
        if code_unit:
            # Extract relevant code snippet (first 300 chars)
            code_snippet = code_unit.content[:300]
            if len(code_unit.content) > 300:
                code_snippet += "..."
        
        prompt = f"""
Analyze the following vulnerability finding and decide if dynamic verification is needed:

Vulnerability Details:
- Type: {finding.type}
- Severity: {finding.severity}
- Confidence: {finding.confidence}
- File: {finding.file_path}
- Message: {finding.message}

Code Context (if available):
{code_snippet}

Please determine:
1. Should we perform dynamic verification? (Yes/No)
2. What is your confidence in this decision? (0.0-1.0)
3. What strategy should we use? (harness/direct/skip)
4. Why? (Brief explanation)

Output ONLY a valid JSON object with these keys:
- "should_validate": boolean
- "confidence": float (0.0-1.0)
- "strategy": string ("harness", "direct", or "skip")
- "reason": string

Example output:
{{"should_validate": true, "confidence": 0.9, "strategy": "harness", "reason": "Command injection vulnerability with high severity and code context showing os.system call."}}
"""
        
        try:
            response, _ = self._llm_client.generate_text(prompt)
            import json
            result = json.loads(response)
            
            return {
                "should_validate": bool(result.get("should_validate", False)),
                "confidence": float(result.get("confidence", 0.0)),
                "strategy": result.get("strategy", "skip"),
                "reason": result.get("reason", "AI decision"),
                "source": "ai"
            }
        except Exception as e:
            logger.error(f"Failed to parse AI response: {e}")
            return self._rule_based_decision(finding)
    
    def _rule_based_decision(self, finding: RawFinding) -> Dict[str, Any]:
        """
        Use rule-based logic to make the validation decision.
        
        Args:
            finding: The vulnerability finding
        
        Returns:
            Decision dictionary
        """
        vuln_type = finding.type.lower()
        severity = finding.severity.upper()
        confidence_level = finding.confidence.lower()
        
        # High-value vulnerabilities - always validate
        high_value_types = [
            "command_injection",
            "rce",
            "remote_code_execution",
            "code_execution"
        ]
        
        # Medium-value vulnerabilities - validate if severity is high
        medium_value_types = [
            "path_traversal",
            "sql_injection",
            "ssrf",
            "server_side_request_forgery",
            "deserialization",
            "unserialize"
        ]
        
        # Low-value vulnerabilities - skip validation
        low_value_types = [
            "information_disclosure",
            "info_disclosure",
            "hardcoded_secret",
            "hardcoded_api_key",
            "missing_authentication",
            "missing_authorization",
            "weak_password",
            "config_error"
        ]
        
        # Decision logic
        if vuln_type in high_value_types:
            return {
                "should_validate": True,
                "confidence": 0.95,
                "strategy": "harness",
                "reason": f"{finding.type} is a high-value vulnerability that benefits from dynamic verification",
                "source": "rules"
            }
        
        if vuln_type in medium_value_types:
            if severity == "ERROR" or severity == "HIGH":
                return {
                    "should_validate": True,
                    "confidence": 0.80,
                    "strategy": "direct",
                    "reason": f"{finding.type} with high severity should be validated",
                    "source": "rules"
                }
            elif confidence_level == "high":
                return {
                    "should_validate": True,
                    "confidence": 0.70,
                    "strategy": "direct",
                    "reason": f"{finding.type} with high confidence should be validated",
                    "source": "rules"
                }
            else:
                return {
                    "should_validate": False,
                    "confidence": 0.85,
                    "strategy": "skip",
                    "reason": f"{finding.type} with medium/low severity and confidence doesn't require validation",
                    "source": "rules"
                }
        
        if vuln_type in low_value_types:
            return {
                "should_validate": False,
                "confidence": 0.90,
                "strategy": "skip",
                "reason": f"{finding.type} is a low-value vulnerability that doesn't benefit from dynamic verification",
                "source": "rules"
            }
        
        # Default: validate for ERROR severity, skip otherwise
        if severity == "ERROR":
            return {
                "should_validate": True,
                "confidence": 0.75,
                "strategy": "direct",
                "reason": f"Default: {finding.type} with ERROR severity",
                "source": "rules"
            }
        
        return {
            "should_validate": False,
            "confidence": 0.70,
            "strategy": "skip",
            "reason": f"Default: {finding.type} with {severity} severity",
            "source": "rules"
        }


# Singleton instance
_decider_instance = None

def get_decider(llm_client=None) -> AIValidationDecider:
    """Get the singleton AI validation decider instance."""
    global _decider_instance
    if _decider_instance is None:
        _decider_instance = AIValidationDecider(llm_client)
    return _decider_instance