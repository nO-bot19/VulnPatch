"""
AI-based Patch Generator.

This module provides functionality to generate code patches for vulnerabilities
using LLM. It generates actual code changes that can be applied directly.
"""

import json
import difflib
from typing import List, Dict, Any, Optional, Tuple

from llm.base import LLMClientBase, LLMResponse
from audit_core.models import RawFinding, CodeUnit


class PatchGenerator:
    """
    AI-powered patch generator.
    
    Uses LLM to analyze vulnerabilities and generate actual code patches
    that can be applied to fix the issues.
    """
    
    def __init__(self, llm_client: LLMClientBase):
        """
        Initialize the patch generator.
        
        Args:
            llm_client: LLM client to use for generating patches
        """
        self._llm_client = llm_client
    
    def generate_patches(
        self,
        findings: List[RawFinding],
        code_units: Optional[List[CodeUnit]] = None
    ) -> List[Dict[str, Any]]:
        """
        Generate patches for vulnerabilities.
        
        Args:
            findings: List of vulnerability findings
            code_units: Optional list of code units for context
            
        Returns:
            List of patch suggestions with details
        """
        patches = []
        
        for finding in findings:
            patch = self._generate_single_patch(finding, code_units)
            patches.append(patch)
        
        return patches
    
    def _generate_single_patch(
        self,
        finding: RawFinding,
        code_units: Optional[List[CodeUnit]] = None
    ) -> Dict[str, Any]:
        """
        Generate a patch for a single vulnerability.
        
        Args:
            finding: The vulnerability finding
            code_units: Optional code units for context
            
        Returns:
            Patch dictionary with before/after code and metadata
        """
        # Get relevant code context
        code_context = ""
        target_code_unit = None
        if code_units:
            for cu in code_units:
                if cu.path == finding.file_path:
                    code_context = cu.content
                    target_code_unit = cu
                    break
        
        # Build prompt
        prompt = self._build_patch_prompt(finding, code_context)
        
        try:
            response = self._llm_client.generate(
                prompt=prompt,
                system_prompt="你是一位资深安全工程师和代码审计专家。请提供可直接应用的代码补丁。用中文回复。"
            )
            
            if response.success and response.content:
                result = self._parse_patch_response(finding, response.content, target_code_unit)
                return result
            else:
                return self._get_default_patch(finding, target_code_unit)
                
        except Exception as e:
            return {
                "finding_id": finding.id,
                "success": False,
                "error": str(e),
                "patch_type": "manual",
                "before_code": "",
                "after_code": "",
                "diff": "",
                "explanation": "生成补丁时出错",
                "llm_used": False,
                "confidence": 0.0
            }
    
    def _build_patch_prompt(self, finding: RawFinding, code_context: str) -> str:
        """Build the prompt for patch generation (in Chinese)."""
        prompt = f"""## 漏洞补丁生成请求

**漏洞详情:**
- 类型: {finding.type}
- 严重程度: {finding.severity}
- 置信度: {finding.confidence}
- 文件: {finding.file_path}
- 行号: {finding.start_line} - {finding.end_line}
- 描述: {finding.message}
- 规则ID: {finding.rule_id}

"""
        
        if code_context:
            prompt += f"""**代码上下文:**
```python
{code_context}
```

"""
        
        prompt += """请提供详细的代码补丁，包括：
1. **漏洞解释**: 漏洞是什么，为什么危险
2. **修复方案**: 具体的修复方法
3. **修复前代码**: 需要修改的原始代码片段
4. **修复后代码**: 修复后的代码
5. **补丁差异**: diff格式的变更

请用JSON格式输出，如下所示：
{
    "vulnerability_explanation": "漏洞解释（中文）",
    "fix_strategy": "修复策略（中文）",
    "before_code": "修复前的代码",
    "after_code": "修复后的代码",
    "diff": "diff格式的变更",
    "confidence": 0.8
}
"""
        
        return prompt
    
    def _parse_patch_response(
        self,
        finding: RawFinding,
        response_text: str,
        code_unit: Optional[CodeUnit]
    ) -> Dict[str, Any]:
        """Parse the LLM response into patch format."""
        try:
            # Try to parse as JSON
            data = json.loads(response_text)
            
            before_code = data.get("before_code") or data.get("修复前代码") or ""
            after_code = data.get("after_code") or data.get("修复后代码") or ""
            diff = data.get("diff") or ""
            
            # 如果没有提供diff，自动生成
            if not diff and before_code and after_code:
                diff = self._generate_diff(before_code, after_code)
            
            return {
                "finding_id": finding.id,
                "success": True,
                "patch_type": "automatic",
                "before_code": before_code,
                "after_code": after_code,
                "diff": diff,
                "explanation": data.get("vulnerability_explanation") or data.get("漏洞解释") or "",
                "fix_strategy": data.get("fix_strategy") or data.get("修复策略") or "",
                "confidence": data.get("confidence") or 0.7,
                "llm_used": True,
                "raw_response": response_text[:1000]
            }
        except json.JSONDecodeError:
            # 如果不是JSON，尝试提取代码块
            return self._parse_text_response(finding, response_text, code_unit)
    
    def _parse_text_response(
        self,
        finding: RawFinding,
        response_text: str,
        code_unit: Optional[CodeUnit]
    ) -> Dict[str, Any]:
        """Parse non-JSON response."""
        # 尝试从文本中提取代码块
        before_code = ""
        after_code = ""
        
        lines = response_text.split('\n')
        in_before = False
        in_after = False
        
        for line in lines:
            if "修复前" in line or "before" in line.lower():
                in_before = True
                in_after = False
                continue
            if "修复后" in line or "after" in line.lower():
                in_after = True
                in_before = False
                continue
            if line.startswith("```"):
                in_before = False
                in_after = False
                continue
            
            if in_before:
                before_code += line + "\n"
            elif in_after:
                after_code += line + "\n"
        
        diff = self._generate_diff(before_code.strip(), after_code.strip())
        
        return {
            "finding_id": finding.id,
            "success": True,
            "patch_type": "automatic",
            "before_code": before_code.strip(),
            "after_code": after_code.strip(),
            "diff": diff,
            "explanation": response_text[:500],
            "fix_strategy": "",
            "confidence": 0.6,
            "llm_used": True,
            "raw_response": response_text[:1000]
        }
    
    def _generate_diff(self, before: str, after: str) -> str:
        """Generate diff between before and after code."""
        if not before or not after:
            return ""
        
        before_lines = before.split('\n')
        after_lines = after.split('\n')
        
        differ = difflib.Differ()
        diff_result = list(differ.compare(before_lines, after_lines))
        
        return '\n'.join(diff_result)
    
    def _get_default_patch(
        self,
        finding: RawFinding,
        code_unit: Optional[CodeUnit]
    ) -> Dict[str, Any]:
        """Get default patch suggestion based on finding type."""
        default_patches = {
            "SQL Injection": {
                "explanation": "SQL注入发生在用户输入被直接拼接到SQL查询中时。参数化查询将SQL逻辑与用户输入分离。",
                "fix_strategy": "使用参数化查询或预编译语句",
                "before_code": "cursor.execute(f\"SELECT * FROM users WHERE name = '{input}'\")",
                "after_code": "cursor.execute(\"SELECT * FROM users WHERE name = ?\", (input,))",
                "confidence": 0.9
            },
            "Command Injection": {
                "explanation": "命令注入允许攻击者执行任意系统命令。使用subprocess时设置shell=False可防止命令注入。",
                "fix_strategy": "避免使用用户输入执行系统命令。如必须，使用subprocess并设置shell=False",
                "before_code": "os.system(f\"ls {user_input}\")",
                "after_code": "subprocess.run(['ls', user_input], shell=False)",
                "confidence": 0.9
            },
            "XSS": {
                "explanation": "跨站脚本攻击（XSS）允许攻击者注入恶意脚本。在显示用户输入前进行HTML消毒可以防止XSS攻击。",
                "fix_strategy": "在HTML输出前对用户输入进行消毒",
                "before_code": "response.send(f\"<div>{user_input}</div>\")",
                "after_code": "from bleach import clean\nresponse.send(f\"<div>{clean(user_input)}</div>\")",
                "confidence": 0.85
            },
            "Dangerous Code Execution": {
                "explanation": "危险代码执行漏洞允许攻击者执行任意代码。应避免使用eval()等危险函数。",
                "fix_strategy": "避免使用eval()、exec()等危险函数。使用安全的替代方案。",
                "before_code": "eval(user_input)",
                "after_code": "# 使用安全的替代方案\nresult = safe_eval(user_input)",
                "confidence": 0.85
            },
            "Path Traversal": {
                "explanation": "路径遍历漏洞允许攻击者访问系统文件。应验证用户输入的路径。",
                "fix_strategy": "验证用户输入的路径，确保它在允许的目录内",
                "before_code": "with open(f\"/var/data/{user_input}\") as f:",
                "after_code": "import os\npath = os.path.join('/var/data', user_input)\nif not path.startswith('/var/data'):\n    raise ValueError('Invalid path')\nwith open(path) as f:",
                "confidence": 0.9
            },
            "Hardcoded Secrets": {
                "explanation": "硬编码的密钥、密码等敏感信息会被泄露。应使用环境变量或密钥管理服务。",
                "fix_strategy": "将敏感信息存储在环境变量或密钥管理服务中",
                "before_code": "API_KEY = 'secret123'",
                "after_code": "import os\nAPI_KEY = os.environ.get('API_KEY')",
                "confidence": 0.95
            },
            "Insecure Deserialization": {
                "explanation": "不安全的反序列化允许攻击者执行任意代码。应使用安全的序列化格式。",
                "fix_strategy": "使用JSON等安全格式替代pickle等危险格式",
                "before_code": "import pickle\nobj = pickle.loads(data)",
                "after_code": "import json\nobj = json.loads(data)",
                "confidence": 0.85
            }
        }
        
        base_type = finding.type.replace("_", " ")
        patch_info = default_patches.get(base_type, {
            "explanation": f"检测到漏洞类型: {finding.type}",
            "fix_strategy": "请手动检查并修复此漏洞",
            "before_code": "",
            "after_code": "",
            "confidence": 0.5
        })
        
        diff = self._generate_diff(patch_info.get("before_code", ""), patch_info.get("after_code", ""))
        
        return {
            "finding_id": finding.id,
            "success": True,
            "patch_type": "manual",
            "before_code": patch_info.get("before_code", ""),
            "after_code": patch_info.get("after_code", ""),
            "diff": diff,
            "explanation": patch_info.get("explanation", ""),
            "fix_strategy": patch_info.get("fix_strategy", ""),
            "confidence": patch_info.get("confidence", 0.5),
            "llm_used": False
        }
    
    def apply_patch(self, original_code: str, patch: Dict[str, Any]) -> Tuple[str, bool]:
        """
        Apply patch to original code.
        
        Args:
            original_code: The original code
            patch: Patch dictionary containing before_code and after_code
            
        Returns:
            Tuple of (modified_code, success)
        """
        before_code = patch.get("before_code", "")
        after_code = patch.get("after_code", "")
        
        if not before_code or not after_code:
            return original_code, False
        
        if before_code in original_code:
            modified_code = original_code.replace(before_code, after_code)
            return modified_code, True
        
        # Try partial match
        lines = original_code.split('\n')
        before_lines = before_code.split('\n')
        after_lines = after_code.split('\n')
        
        for i in range(len(lines) - len(before_lines) + 1):
            window = '\n'.join(lines[i:i+len(before_lines)])
            if window.strip() == before_code.strip():
                modified_lines = lines[:i] + after_lines + lines[i+len(before_lines):]
                return '\n'.join(modified_lines), True
        
        return original_code, False
