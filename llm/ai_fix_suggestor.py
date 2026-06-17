"""
AI-based fix suggestion generator.

This module provides functionality to generate vulnerability fix suggestions
using LLM (Deepseek API).
"""

import json
from typing import List, Dict, Any, Optional

from llm.base import LLMClientBase, LLMResponse
from audit_core.models import RawFinding, CodeUnit


class AIFixSuggestor:
    """
    AI-powered fix suggestion generator.
    
    Uses Deepseek API to analyze vulnerabilities and generate fix suggestions.
    """
    
    def __init__(self, llm_client: LLMClientBase):
        """
        Initialize the fix suggestor.
        
        Args:
            llm_client: LLM client to use for generating suggestions
        """
        self._llm_client = llm_client
    
    def generate_fix_suggestions(
        self,
        findings: List[RawFinding],
        code_units: Optional[List[CodeUnit]] = None
    ) -> List[Dict[str, Any]]:
        """
        Generate fix suggestions for vulnerabilities.
        
        Args:
            findings: List of vulnerability findings
            code_units: Optional list of code units for context
            
        Returns:
            List of fix suggestions with details
        """
        suggestions = []
        
        for finding in findings:
            suggestion = self._generate_single_fix(finding, code_units)
            suggestions.append(suggestion)
        
        return suggestions
    
    def _generate_single_fix(
        self,
        finding: RawFinding,
        code_units: Optional[List[CodeUnit]] = None
    ) -> Dict[str, Any]:
        """
        Generate a fix suggestion for a single vulnerability.
        
        Args:
            finding: The vulnerability finding
            code_units: Optional code units for context
            
        Returns:
            Fix suggestion dictionary
        """
        # Get relevant code context
        code_context = ""
        if code_units:
            for cu in code_units:
                if cu.path == finding.file_path:
                    code_context = cu.content[:800]
                    break
        
        # Build prompt
        prompt = self._build_fix_prompt(finding, code_context)
        
        try:
            response = self._llm_client.generate(
                prompt=prompt,
                system_prompt="你是一位资深安全工程师和代码审计专家。请提供详细、可操作的漏洞修复建议。用中文回复。"
            )
            
            print(f"DEBUG AIFix: LLM response success={response.success}, content_length={len(response.content) if response.content else 0}")
            
            if response.success and response.content:
                result = self._parse_fix_response(finding, response.content)
                print(f"DEBUG AIFix: Parsed suggestion length={len(result.get('suggestion', ''))}, llm_used={result.get('llm_used')}")
                return result
            else:
                print(f"DEBUG AIFix: LLM failed, using default fix. Error: {response.error}")
                return self._get_default_fix(finding)
                
        except Exception as e:
            return {
                "finding_id": finding.id,
                "success": False,
                "error": str(e),
                "suggestion": "Failed to generate fix suggestion",
                "code_example": "",
                "explanation": "",
                "llm_used": False
            }
    
    def _build_fix_prompt(self, finding: RawFinding, code_context: str) -> str:
        """Build the prompt for fix generation (in Chinese)."""
        prompt = f"""## 漏洞分析与修复建议请求

**漏洞详情:**
- 类型: {finding.type}
- 严重程度: {finding.severity}
- 置信度: {finding.confidence}
- 文件: {finding.file_path}
- 行号: {finding.start_line}
- 描述: {finding.message}
- 规则ID: {finding.rule_id}

"""
        
        if code_context:
            prompt += f"""**代码上下文:**
```python
{code_context}
```

"""
        
        prompt += """请提供详细的漏洞修复建议，包括：
1. **漏洞解释**: 漏洞是什么，为什么危险
2. **修复策略**: 如何修复这个漏洞
3. **代码示例**: 修复后的代码片段
4. **其他建议**: 其他安全改进建议

请用中文回复，并按以下JSON格式输出：
{
    "vulnerability_explanation": "漏洞解释（中文）",
    "fix_strategy": "修复策略（中文）",
    "code_example": "修复后的代码",
    "recommendations": "其他建议（中文）"
}
"""
        
        return prompt
    
    def _parse_fix_response(self, finding: RawFinding, response_text: str) -> Dict[str, Any]:
        """Parse the LLM response."""
        print(f"DEBUG: Parsing response, length={len(response_text)}")
        
        try:
            # Try to parse as JSON
            data = json.loads(response_text)
            print("DEBUG: JSON parse successful")
            
            # 提取修复建议（支持多种字段名）
            suggestion = data.get("fix_strategy") or data.get("suggestion") or data.get("修复策略")
            
            return {
                "finding_id": finding.id,
                "success": True,
                "suggestion": suggestion or response_text,
                "code_example": data.get("code_example") or data.get("代码示例") or "",
                "explanation": data.get("vulnerability_explanation") or data.get("漏洞解释") or "",
                "recommendations": data.get("recommendations") or data.get("其他建议") or "",
                "llm_used": True,
                "raw_response": response_text[:500]  # 只保存前500字符
            }
        except json.JSONDecodeError as e:
            print(f"DEBUG: JSON parse failed: {e}")
            # 如果不是 JSON，直接返回原始响应作为建议
            return {
                "finding_id": finding.id,
                "success": True,
                "suggestion": response_text,
                "code_example": "",
                "explanation": "",
                "recommendations": "",
                "llm_used": True,
                "raw_response": response_text[:500]
            }
    
    def _get_default_fix(self, finding: RawFinding) -> Dict[str, Any]:
        """Get default fix suggestion based on finding type (in Chinese)."""
        default_suggestions = {
            "SQL Injection": {
                "suggestion": "使用参数化查询或预编译语句",
                "code_example": "# 修复前（有漏洞）\ncursor.execute(f\"SELECT * FROM users WHERE name = '{input}'\")\n\n# 修复后（安全）\ncursor.execute(\"SELECT * FROM users WHERE name = ?\", (input,))",
                "explanation": "SQL注入发生在用户输入被直接拼接到SQL查询中时。参数化查询将SQL逻辑与用户输入分离，防止攻击者操纵查询。"
            },
            "Command Injection": {
                "suggestion": "避免使用用户输入执行系统命令。如必须，使用 subprocess 并设置 shell=False",
                "code_example": "# 修复前（有漏洞）\nos.system(f\"ls {user_input}\")\n\n# 修复后（安全）\nsubprocess.run(['ls', user_input], shell=False)",
                "explanation": "命令注入允许攻击者执行任意系统命令。使用 subprocess 时设置 shell=False 可防止命令注入。"
            },
            "XSS": {
                "suggestion": "在HTML输出前对用户输入进行消毒",
                "code_example": "# 修复前（有漏洞）\nresponse.send(f\"<div>{user_input}</div>\")\n\n# 修复后（安全）\nfrom bleach import clean\nresponse.send(f\"<div>{clean(user_input)}</div>\")",
                "explanation": "跨站脚本攻击（XSS）允许攻击者注入恶意脚本。在显示用户输入前进行HTML消毒可以防止XSS攻击。"
            }
        }
        
        base_type = finding.type.replace("_", " ")
        suggestion = default_suggestions.get(base_type, {
            "suggestion": "请检查代码中的潜在安全问题",
            "code_example": "",
            "explanation": ""
        })
        
        return {
            "finding_id": finding.id,
            "success": True,
            "suggestion": suggestion.get("suggestion", "请检查代码中的潜在安全问题"),
            "code_example": suggestion.get("code_example", ""),
            "explanation": suggestion.get("explanation", ""),
            "recommendations": "",
            "llm_used": False
        }
