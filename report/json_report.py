"""
JSON report generator.

Generates JSON-format audit reports from AuditResult objects.
"""

import json
from audit_core.models import AuditResult


def build_json_report(result: AuditResult) -> dict:
    """
    Build a JSON-serializable report from an audit result.
    
    Args:
        result: The audit result to convert
        
    Returns:
        Dictionary that can be serialized to JSON
    """
    return result.to_dict()


def generate(result: AuditResult) -> str:
    """
    Generate a JSON report string from an audit result.
    
    Args:
        result: The audit result to convert
        
    Returns:
        JSON-formatted string
    """
    report_dict = build_json_report(result)
    return json.dumps(report_dict, indent=2, ensure_ascii=False)
