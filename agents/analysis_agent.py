"""
Analysis agent for vulnerability hypothesis generation.

The AnalysisAgent analyzes RawFinding objects and generates hypotheses
about potential vulnerabilities using LLM or fallback logic.
"""

from typing import Any

from audit_core.models import RawFinding, AgentHypothesis, AgentLog, CodeUnit
from agents.interfaces import AnalysisAgentBase


class AnalysisAgent(AnalysisAgentBase):
    """
    Agent that analyzes findings and generates vulnerability hypotheses.

    Uses LLM for deep analysis when available, falls back to rule-based
    explanations when LLM is unavailable or fails.

    Input:
        finding: RawFinding to analyze
        code_unit: Optional CodeUnit for context

    Output:
        Tuple of (AgentHypothesis, AgentLog)

    Does NOT read files directly - only uses provided context.
    Supports LLM fallback for resilience.
    """

    name = "analysis"

    # Severity to confidence mapping
    SEVERITY_CONFIDENCE = {
        "ERROR": "high",
        "WARN": "medium",
        "INFO": "low",
    }

    # Finding type to vulnerability type mapping
    TYPE_VULN_MAP = {
        "sql_injection": "SQL Injection",
        "command_injection": "Command Injection",
        "xss": "Cross-Site Scripting (XSS)",
        "path_traversal": "Path Traversal",
        "deserialization": "Insecure Deserialization",
        "ssrf": "Server-Side Request Forgery (SSRF)",
        "file_upload": "Unrestricted File Upload",
        "hardcoded_secret": "Hardcoded Secret",
        "weak_crypto": "Weak Cryptography",
        "insecure_random": "Insecure Randomness",
        "debug_info": "Debug Information Exposure",
        "info_disclosure": "Information Disclosure",
    }

    def __init__(self, llm_client: Any | None = None) -> None:
        """
        Initialize the AnalysisAgent.

        Args:
            llm_client: Optional LLM client for LLM-powered analysis.
                       If None, uses rule-based fallback.
        """
        self._llm_client = llm_client

    def set_llm_client(self, llm_client: Any) -> None:
        """
        Set the LLM client for the analysis agent.
        
        Args:
            llm_client: LLM client to use for analysis
        """
        self._llm_client = llm_client

    def get_llm_client(self) -> Any | None:
        """
        Get the current LLM client.
        
        Returns:
            The current LLM client, or None if not set
        """
        return self._llm_client

    def run(
        self,
        finding: RawFinding,
        code_unit: CodeUnit | None = None,
    ) -> tuple[AgentHypothesis, AgentLog]:
        """
        Analyze a finding and generate a hypothesis.

        Args:
            finding: The RawFinding to analyze
            code_unit: Optional CodeUnit for context

        Returns:
            Tuple of (AgentHypothesis, AgentLog)
        """
        try:
            # Try LLM analysis first
            hypothesis, log = self._analyze_with_llm(finding, code_unit)
        except Exception:
            # Fall back to rule-based analysis
            hypothesis, log = self._analyze_with_fallback(finding, code_unit)

        return hypothesis, log

    def _analyze_with_llm(
        self,
        finding: RawFinding,
        code_unit: CodeUnit | None = None,
    ) -> tuple[AgentHypothesis, AgentLog]:
        """
        Analyze using LLM for deep vulnerability analysis.

        Args:
            finding: The RawFinding to analyze
            code_unit: Optional CodeUnit for context

        Returns:
            Tuple of (AgentHypothesis, AgentLog)
        """
        # If no LLM client, use fallback
        if self._llm_client is None:
            return self._analyze_with_fallback(finding, code_unit)

        # Build analysis prompt
        prompt = self._build_analysis_prompt(finding, code_unit)

        try:
            # Call LLM API
            response = self._llm_client.generate(
                prompt=prompt,
                system_prompt="You are a security expert analyzing vulnerability findings. Provide concise, actionable analysis."
            )

            if not response.success:
                # Fall back if LLM call fails
                return self._analyze_with_fallback(finding, code_unit)

            # Parse LLM response
            analysis_text = response.content
            vuln_type, reasoning = self._parse_llm_response(analysis_text, finding)

            # Map severity to confidence
            confidence = self.SEVERITY_CONFIDENCE.get(finding.severity, "low")

            # Create hypothesis
            hypothesis = AgentHypothesis(
                agent_name=self.name,
                finding_id=finding.id,
                hypothesis=vuln_type,
                vulnerability_type=vuln_type,
                reasoning_summary=reasoning,
                confidence=confidence,
                supporting_evidence_ids=[finding.id],
                metadata={
                    "finding_type": finding.type,
                    "finding_severity": finding.severity,
                    "engine": finding.engine,
                    "file_path": finding.file_path,
                    "line_number": finding.start_line,
                    "has_code_context": code_unit is not None,
                    "analysis_method": "llm",
                    "llm_model": getattr(response, 'model', 'unknown'),
                    "llm_tokens": getattr(response, 'tokens_used', 0),
                    "cwe": finding.cwe,
                }
            )

            # Create log
            log = AgentLog(
                agent_name=self.name,
                stage="analysis",
                message=f"LLM analyzed {finding.type} finding in {finding.file_path}:{finding.start_line}",
                input_refs=[finding.id],
                output_refs=[hypothesis.id],
                metadata={
                    "analysis_method": "llm",
                    "vulnerability_type": vuln_type,
                    "confidence": confidence,
                    "llm_latency_ms": getattr(response, 'latency_ms', 0),
                    "llm_provider": getattr(self._llm_client, 'provider_name', 'unknown'),
                }
            )

            return hypothesis, log

        except Exception:
            # Fall back on any error
            return self._analyze_with_fallback(finding, code_unit)

    def _build_analysis_prompt(self, finding: RawFinding, code_unit: CodeUnit | None) -> str:
        """Build analysis prompt for LLM."""
        prompt = f"""Analyze the following security finding:

Finding Type: {finding.type}
Severity: {finding.severity}
Confidence: {finding.confidence}
File: {finding.file_path}
Line: {finding.start_line}
Message: {finding.message}
Rule ID: {finding.rule_id}
Engine: {finding.engine}
"""

        if code_unit and code_unit.content:
            prompt += f"\nCode Context:\n```{code_unit.content[:500]}```\n"

        if finding.evidence:
            prompt += f"\nEvidence: {finding.evidence}\n"

        prompt += "\nPlease provide:\n1. Vulnerability type classification\n2. Brief explanation of the risk\n3. Recommended remediation"

        return prompt

    def _parse_llm_response(self, response_text: str, finding: RawFinding) -> tuple[str, str]:
        """Parse LLM response to extract vulnerability type and reasoning."""
        lines = response_text.strip().split('\n')

        vuln_type = self.TYPE_VULN_MAP.get(finding.type, f"Potential {finding.type.replace('_', ' ').title()}")

        # Try to extract vulnerability type from response
        for line in lines[:3]:
            if 'vulnerability' in line.lower() or 'injection' in line.lower() or 'xss' in line.lower():
                vuln_type = line.strip().strip('1234567890.、- ').strip()
                break

        reasoning = response_text[:300] if len(response_text) > 300 else response_text

        return vuln_type, reasoning

    def _analyze_with_fallback(
        self,
        finding: RawFinding,
        code_unit: CodeUnit | None = None,
    ) -> tuple[AgentHypothesis, AgentLog]:
        """
        Rule-based fallback analysis when LLM is unavailable.

        Args:
            finding: The RawFinding to analyze
            code_unit: Optional CodeUnit for context

        Returns:
            Tuple of (AgentHypothesis, AgentLog)
        """
        # Map finding type to vulnerability type
        vuln_type = self.TYPE_VULN_MAP.get(
            finding.type,
            f"Potential {finding.type.replace('_', ' ').title()}"
        )

        # Map severity to confidence
        confidence = self.SEVERITY_CONFIDENCE.get(finding.severity, "low")

        # Generate reasoning based on finding type
        reasoning = self._generate_reasoning(finding, code_unit)

        # Create hypothesis
        hypothesis = AgentHypothesis(
            agent_name=self.name,
            finding_id=finding.id,
            hypothesis=f"{vuln_type} vulnerability detected",
            vulnerability_type=vuln_type,
            reasoning_summary=reasoning,
            confidence=confidence,
            supporting_evidence_ids=[finding.id],
            metadata={
                "finding_type": finding.type,
                "finding_severity": finding.severity,
                "engine": finding.engine,
                "file_path": finding.file_path,
                "line_number": finding.start_line,
                "has_code_context": code_unit is not None,
            }
        )

        # Create log
        log = AgentLog(
            agent_name=self.name,
            stage="analysis",
            message=f"Analyzed {finding.type} finding in {finding.file_path}:{finding.start_line}",
            input_refs=[finding.id],
            output_refs=[hypothesis.id],
            metadata={
                "analysis_method": "fallback",
                "vulnerability_type": vuln_type,
                "confidence": confidence,
            }
        )

        return hypothesis, log

    def _generate_reasoning(
        self,
        finding: RawFinding,
        code_unit: CodeUnit | None = None,
    ) -> str:
        """
        Generate reasoning summary for a finding.

        Args:
            finding: The RawFinding
            code_unit: Optional CodeUnit for context

        Returns:
            Reasoning string
        """
        base_reasoning = finding.message

        if code_unit:
            base_reasoning += f" Context from {code_unit.path} supports this assessment."

        # Add type-specific reasoning
        type_reasoning = {
            "sql_injection": "User input flows directly into SQL query without sanitization.",
            "command_injection": "User input is passed to command execution functions.",
            "xss": "User input is rendered in HTML without proper encoding.",
            "path_traversal": "User input is used to construct file paths without validation.",
            "deserialization": "Untrusted data is deserialized without type checking.",
            "ssrf": "User-controlled URL is used for server-side requests.",
            "file_upload": "File upload lacks validation of file type and content.",
            "hardcoded_secret": "Sensitive credentials are hardcoded in source code.",
            "weak_crypto": "Weak cryptographic algorithms or improper usage detected.",
            "insecure_random": "Predictable random number generation for security purposes.",
        }

        specific = type_reasoning.get(finding.type, "")
        if specific:
            base_reasoning += f" {specific}"

        return base_reasoning
