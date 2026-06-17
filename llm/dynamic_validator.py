"""
Dynamic Vulnerability Validator

This module provides functionality to dynamically verify vulnerabilities
by executing suspicious code in a Docker sandbox environment.

Key features:
- Execute code in isolated Docker containers
- Verify vulnerability existence and severity
- Provide verification confidence scores
- Integrate with existing scan findings
"""

import logging
from typing import List, Dict, Any, Optional
from audit_core.models import RawFinding, CodeUnit

logger = logging.getLogger(__name__)


class DynamicValidator:
    """
    Validates vulnerabilities by executing code in a Docker sandbox.
    """
    
    def __init__(self):
        self._sandbox = None
        self._available = False
        self._init_sandbox()
    
    def _init_sandbox(self):
        """Initialize the Docker sandbox."""
        try:
            from docker.docker_sandbox import get_sandbox
            self._sandbox = get_sandbox()
            self._available = self._sandbox.is_available()
            if self._available:
                logger.info("Docker sandbox initialized successfully")
            else:
                logger.warning("Docker sandbox not available - dynamic verification disabled")
        except Exception as e:
            logger.error(f"Failed to initialize Docker sandbox: {e}")
            self._available = False
    
    def is_available(self) -> bool:
        """Check if dynamic verification is available."""
        return self._available
    
    def validate_findings(
        self,
        findings: List[RawFinding],
        code_units: Optional[List[CodeUnit]] = None
    ) -> List[Dict[str, Any]]:
        """
        Validate a list of findings by executing code in Docker sandbox.
        
        Args:
            findings: List of vulnerability findings to validate
            code_units: Optional code units for context
        
        Returns:
            List of validation results
        """
        if not self._available:
            return self._get_unavailable_results(findings)
        
        results = []
        
        for finding in findings:
            result = self._validate_finding(finding, code_units)
            results.append(result)
        
        return results
    
    def _validate_finding(
        self,
        finding: RawFinding,
        code_units: Optional[List[CodeUnit]] = None
    ) -> Dict[str, Any]:
        """
        Validate a single finding.
        
        Args:
            finding: The vulnerability finding to validate
            code_units: Optional code units for context
        
        Returns:
            Validation result dictionary
        """
        try:
            # Get the relevant code snippet
            code = self._extract_code_snippet(finding, code_units)
            
            if not code:
                return {
                    "finding_id": finding.id,
                    "validated": False,
                    "confidence": 0.0,
                    "message": "No code snippet available for validation",
                    "execution_result": None,
                    "verified": False
                }
            
            # Execute in sandbox
            result = self._sandbox.verify_vulnerability(
                code=code,
                language=self._get_language(finding),
                vulnerability_type=finding.type
            )
            
            return {
                "finding_id": finding.id,
                "validated": True,
                "confidence": result.get("confidence", 0.0),
                "message": result.get("message", ""),
                "execution_result": result.get("details", {}),
                "verified": result.get("verified", False)
            }
            
        except Exception as e:
            logger.error(f"Error validating finding {finding.id}: {e}")
            return {
                "finding_id": finding.id,
                "validated": False,
                "confidence": 0.0,
                "message": f"Validation error: {str(e)}",
                "execution_result": None,
                "verified": False
            }
    
    def _extract_code_snippet(
        self,
        finding: RawFinding,
        code_units: Optional[List[CodeUnit]]
    ) -> str:
        """Extract code snippet from finding or code units."""
        # Try to get snippet from finding metadata
        if finding.metadata and "snippet" in finding.metadata:
            return finding.metadata["snippet"]
        
        # Try to extract from file content
        if code_units and finding.file_path:
            for cu in code_units:
                if cu.path == finding.file_path:
                    lines = cu.content.split('\n')
                    start_line = max(0, finding.start_line - 5) if finding.start_line else 0
                    end_line = start_line + 15
                    return '\n'.join(lines[start_line:end_line])
        
        return ""
    
    def _get_language(self, finding: RawFinding) -> str:
        """Extract language from finding or file path."""
        # Try to get from finding metadata
        if finding.metadata and "language" in finding.metadata:
            return finding.metadata["language"]
        
        # Try to detect from file extension
        if finding.file_path:
            ext = finding.file_path.split('.')[-1].lower()
            ext_map = {
                'py': 'python',
                'js': 'javascript',
                'java': 'java',
                'cpp': 'cpp',
                'c': 'c'
            }
            return ext_map.get(ext, 'python')
        
        return 'python'
    
    def _get_unavailable_results(self, findings: List[RawFinding]) -> List[Dict[str, Any]]:
        """Return results when sandbox is not available."""
        return [{
            "finding_id": f.id,
            "validated": False,
            "confidence": 0.0,
            "message": "Docker sandbox not available",
            "execution_result": None,
            "verified": False
        } for f in findings]
    
    def update_findings_with_validation(
        self,
        findings: List[RawFinding],
        validation_results: List[Dict[str, Any]]
    ) -> List[RawFinding]:
        """
        Update findings with validation results.
        
        Args:
            findings: Original findings
            validation_results: Validation results
        
        Returns:
            Updated findings with validation metadata
        """
        result_map = {r["finding_id"]: r for r in validation_results}
        
        updated_findings = []
        for finding in findings:
            result = result_map.get(finding.id)
            if result:
                # Update finding metadata with validation info
                if finding.metadata is None:
                    finding.metadata = {}
                finding.metadata.update({
                    "dynamically_validated": result.get("validated", False),
                    "validation_confidence": result.get("confidence", 0.0),
                    "validation_verified": result.get("verified", False),
                    "validation_message": result.get("message", "")
                })
            updated_findings.append(finding)
        
        return updated_findings


# Singleton instance
_validator_instance = None

def get_validator() -> DynamicValidator:
    """Get the singleton dynamic validator instance."""
    global _validator_instance
    if _validator_instance is None:
        _validator_instance = DynamicValidator()
    return _validator_instance
