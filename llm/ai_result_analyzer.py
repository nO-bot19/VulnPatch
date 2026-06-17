"""
AI Result Analyzer

This module analyzes the results of dynamic verification tests to determine
if vulnerabilities are real or false positives.

Key features:
- AI-powered result analysis using LLM
- Rule-based fallback for when LLM is unavailable
- Confidence scoring for vulnerability confirmation
- PoC (Proof of Concept) generation
- Evidence collection and documentation
"""

import logging
from typing import Dict, Any, Optional
from audit_core.models import RawFinding

logger = logging.getLogger(__name__)


class AIResultAnalyzer:
    """
    Analyzes dynamic verification results to determine vulnerability validity.
    
    This analyzer evaluates the output from sandbox execution to determine:
    - Whether the vulnerability is confirmed
    - Confidence level in the determination
    - Supporting evidence
    - PoC generation
    """
    
    def __init__(self, llm_client=None):
        """
        Initialize the analyzer.
        
        Args:
            llm_client: Optional LLM client for AI-based analysis.
                        If None, uses rule-based analysis only.
        """
        self._llm_client = llm_client
        self._llm_enabled = llm_client is not None
    
    def set_llm_client(self, llm_client):
        """Set or update the LLM client."""
        self._llm_client = llm_client
        self._llm_enabled = llm_client is not None
    
    def analyze(
        self,
        execution_result: Dict[str, Any],
        finding: RawFinding,
        test_code: str
    ) -> Dict[str, Any]:
        """
        Analyze the execution result to determine vulnerability validity.
        
        Args:
            execution_result: Result from sandbox execution
            finding: The original vulnerability finding
            test_code: The test code that was executed
        
        Returns:
            Analysis result dictionary:
            {
                "is_vulnerable": bool,      # Whether vulnerability is confirmed
                "confidence": float,        # 0.0-1.0 confidence
                "evidence": str,            # Supporting evidence
                "poc": dict,                # Proof of concept
                "source": str               # "ai" or "rules"
            }
        """
        if self._llm_enabled:
            try:
                return self._analyze_with_ai(execution_result, finding, test_code)
            except Exception as e:
                logger.warning(f"AI result analysis failed, falling back to rules: {e}")
        
        return self._analyze_with_rules(execution_result, finding)
    
    def _analyze_with_ai(
        self,
        execution_result: Dict[str, Any],
        finding: RawFinding,
        test_code: str
    ) -> Dict[str, Any]:
        """
        Use LLM to analyze the execution result.
        
        Args:
            execution_result: Result from sandbox execution
            finding: The original vulnerability finding
            test_code: The test code that was executed
        
        Returns:
            Analysis result dictionary
        """
        stdout = execution_result.get("stdout", "")
        stderr = execution_result.get("stderr", "")
        exit_code = execution_result.get("exit_code", 0)
        
        prompt = f"""
You are a security analyst analyzing the results of a vulnerability verification test.

Vulnerability Details:
- Type: {finding.type}
- Severity: {finding.severity}
- Location: {finding.file_path}:{finding.start_line}
- Description: {finding.message}

Test Code Executed:
{test_code[:500]}{'...' if len(test_code) > 500 else ''}

Execution Results:
- Exit Code: {exit_code}
- Stdout:
{stdout}
- Stderr:
{stderr}

Please analyze these results and determine:
1. Is the vulnerability confirmed? (Yes/No/Uncertain)
2. What is your confidence level? (0.0-1.0)
3. What evidence supports your conclusion?
4. Can you provide a PoC (Proof of Concept)?

Output ONLY a valid JSON object with these keys:
- "is_vulnerable": boolean (true/false)
- "confidence": float (0.0-1.0)
- "evidence": string (brief explanation)
- "poc": object with "description" and "payload" keys

Example output:
{{"is_vulnerable": true, "confidence": 0.95, "evidence": "stdout shows successful command execution", "poc": {{"description": "Command injection via user input", "payload": "; id"}}}}
"""
        
        try:
            response, _ = self._llm_client.generate_text(prompt)
            import json
            result = json.loads(response)
            
            return {
                "is_vulnerable": bool(result.get("is_vulnerable", False)),
                "confidence": float(result.get("confidence", 0.0)),
                "evidence": result.get("evidence", ""),
                "poc": result.get("poc", {"description": "", "payload": ""}),
                "source": "ai"
            }
        except Exception as e:
            logger.error(f"Failed to parse AI response: {e}")
            return self._analyze_with_rules(execution_result, finding)
    
    def _analyze_with_rules(self, execution_result: Dict[str, Any], finding: RawFinding) -> Dict[str, Any]:
        """
        Use rule-based logic to analyze the execution result.
        
        Args:
            execution_result: Result from sandbox execution
            finding: The original vulnerability finding
        
        Returns:
            Analysis result dictionary
        """
        vuln_type = finding.type.lower()
        stdout = execution_result.get("stdout", "")
        stderr = execution_result.get("stderr", "")
        
        # Define vulnerability-specific detection patterns
        detection_rules = {
            "command_injection": {
                "patterns": ["uid=", "gid=", "root", "/etc/passwd", "bin/bash"],
                "evidence": "Command execution confirmed",
                "poc": {"description": "Command injection", "payload": "; id"}
            },
            "rce": {
                "patterns": ["uid=", "gid=", "root", "/etc/passwd", "bin/bash"],
                "evidence": "Remote code execution confirmed",
                "poc": {"description": "RCE via command injection", "payload": "; id"}
            },
            "code_execution": {
                "patterns": ["uid=", "gid=", "root", "/etc/passwd"],
                "evidence": "Code execution confirmed",
                "poc": {"description": "Code execution vulnerability", "payload": "__import__('os').system('id')"}
            },
            "sql_injection": {
                "patterns": ["MySQL syntax", "SQL syntax", "ORA-", "PostgreSQL", "syntax error"],
                "evidence": "SQL error indicates injection point",
                "poc": {"description": "SQL injection", "payload": "' OR '1'='1"}
            },
            "path_traversal": {
                "patterns": ["root:", "nobody:", "/etc/passwd", "/etc/shadow"],
                "evidence": "Sensitive file access confirmed",
                "poc": {"description": "Path traversal", "payload": "../../etc/passwd"}
            },
            "ssrf": {
                "patterns": ["169.254.", "localhost", "127.0.0.", "[::1]"],
                "evidence": "Internal resource access confirmed",
                "poc": {"description": "SSRF", "payload": "http://169.254.169.254/latest/meta-data/"}
            },
            "deserialization": {
                "patterns": ["__reduce__", "os.system", "subprocess"],
                "evidence": "Dangerous deserialization confirmed",
                "poc": {"description": "Deserialization attack", "payload": "pickle payload"}
            },
            "eval_injection": {
                "patterns": ["uid=", "gid=", "__import__", "os.system"],
                "evidence": "Eval injection confirmed",
                "poc": {"description": "Eval injection", "payload": "__import__('os').system('id')"}
            },
        }
        
        # Get rules for this vulnerability type
        rules = detection_rules.get(vuln_type, None)
        
        if rules:
            # Check if any pattern matches
            matched_patterns = [p for p in rules["patterns"] if p.lower() in stdout.lower() or p.lower() in stderr.lower()]
            
            if matched_patterns:
                return {
                    "is_vulnerable": True,
                    "confidence": 0.85 + len(matched_patterns) * 0.03,  # Increase confidence with more matches
                    "evidence": f"{rules['evidence']} - matched patterns: {', '.join(matched_patterns)}",
                    "poc": rules["poc"],
                    "source": "rules"
                }
        
        # Default analysis based on general indicators
        # Check for common vulnerability indicators
        vuln_indicators = [
            "root", "uid=", "gid=", "/etc/passwd",
            "MySQL syntax", "SQL syntax",
            "169.254.", "localhost", "127.0.0."
        ]
        
        matched_indicators = [i for i in vuln_indicators if i.lower() in stdout.lower() or i.lower() in stderr.lower()]
        
        if matched_indicators:
            return {
                "is_vulnerable": True,
                "confidence": 0.75 + len(matched_indicators) * 0.05,
                "evidence": f"Vulnerability indicators detected: {', '.join(matched_indicators)}",
                "poc": {"description": f"{finding.type} vulnerability", "payload": "test payload"},
                "source": "rules"
            }
        
        # Check for [VULNERABLE] marker in output
        if "[VULNERABLE]" in stdout or "[VULNERABLE]" in stderr:
            return {
                "is_vulnerable": True,
                "confidence": 0.90,
                "evidence": "Test output marked as vulnerable",
                "poc": {"description": f"{finding.type} vulnerability", "payload": "test payload"},
                "source": "rules"
            }
        
        # Check for error codes indicating success
        exit_code = execution_result.get("exit_code", 0)
        if exit_code == 0 and (stdout or stderr):
            # Successful execution with output might indicate vulnerability
            return {
                "is_vulnerable": True,
                "confidence": 0.60,
                "evidence": "Command executed successfully with output",
                "poc": {"description": f"{finding.type} vulnerability", "payload": "test payload"},
                "source": "rules"
            }
        
        # Default: not confirmed
        return {
            "is_vulnerable": False,
            "confidence": 0.70,
            "evidence": "No vulnerability indicators found in execution output",
            "poc": {"description": "", "payload": ""},
            "source": "rules"
        }


# Singleton instance
_analyzer_instance = None

def get_analyzer(llm_client=None) -> AIResultAnalyzer:
    """Get the singleton AI result analyzer instance."""
    global _analyzer_instance
    if _analyzer_instance is None:
        _analyzer_instance = AIResultAnalyzer(llm_client)
    return _analyzer_instance