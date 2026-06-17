"""
AI 自主漏洞扫描器

使用 LLM 直接分析代码，发现潜在安全漏洞，无需依赖预定义规则。
"""

import json
import uuid
from typing import Any, List, Dict, Optional
from audit_core.models import RawFinding

class AIScanner:
    """
    AI 自主漏洞扫描器
    
    使用 LLM 直接分析代码，发现潜在安全漏洞。
    可以独立于规则引擎运行，利用 LLM 的知识发现未知漏洞。
    """
    
    def __init__(self, llm_client: Any):
        """
        初始化 AI 扫描器
        
        Args:
            llm_client: LLM 客户端实例（如 DeepSeekClient）
        """
        self.llm_client = llm_client
        self._supported_languages = ["python", "javascript", "java", "cpp", "php", "go", "rust"]
    
    def analyze_and_report(self, code: str, language: str = "python") -> Dict[str, Any]:
        """
        分析代码并返回报告格式的结果
        
        Args:
            code: 待扫描的代码字符串
            language: 代码语言（默认 Python）
        
        Returns:
            包含 findings 和 summary 的字典
        """
        findings = self.scan(code, language)
        
        # 统计各类型漏洞数量
        ai_count = len(findings)
        
        return {
            'findings': findings,
            'summary': {
                'ai_findings_count': ai_count,
                'total_findings': ai_count
            }
        }
    
    def scan(self, code: str, language: str = "python") -> List[RawFinding]:
        """
        使用 AI 自主扫描代码中的漏洞
        
        Args:
            code: 待扫描的代码字符串
            language: 代码语言（默认 Python）
        
        Returns:
            发现的漏洞列表
        """
        if language.lower() not in self._supported_languages:
            return []
        
        if not code.strip():
            return []
        
        try:
            # 构建扫描提示
            prompt = self._build_scan_prompt(code, language)
            
            # 调用 LLM
            response = self.llm_client.generate(
                prompt=prompt,
                system_prompt=self._build_system_prompt()
            )
            
            if not response.success:
                return []
            
            # 解析响应
            findings = self._parse_response(response.content, language)
            return findings
        
        except Exception as e:
            print(f"AI Scanner error: {e}")
            return []
    
    def _build_system_prompt(self) -> str:
        """构建系统提示词"""
        return """
你是一名资深的安全研究员和代码审计专家。
你的任务是分析代码并发现潜在的安全漏洞。
请使用专业的安全知识进行分析，不要遗漏任何可能的安全问题。
输出格式必须是严格的 JSON 格式，不要包含任何额外的解释文字。
        """.strip()
    
    def _build_scan_prompt(self, code: str, language: str) -> str:
        """构建扫描提示词"""
        prompt = f"""请分析以下{language}代码，找出所有潜在的安全漏洞：

代码：
```
{code}
```

请按照以下格式输出 JSON 结果：
{{
    "findings": [
        {{
            "type": "漏洞类型（如 SQL Injection、Command Injection、XSS、Path Traversal）",
            "severity": "风险等级（ERROR/高危、WARN/中危、INFO/低危）",
            "confidence": "置信度（high/medium/low）",
            "line": 漏洞所在行号（整数）,
            "message": "漏洞描述",
            "rule_id": "自定义规则ID",
            "cwe": "CWE编号（如 CWE-78）",
            "suggestion": "修复建议"
        }}
    ]
}}

注意事项：
1. 只输出 JSON，不要包含其他文字
2. 如果没有发现漏洞，输出空的 findings 数组
3. 风险等级使用英文：ERROR（高危）、WARN（中危）、INFO（低危）
4. 置信度使用英文：high、medium、low
5. CWE 编号格式：CWE-XXX
6. 漏洞类型使用英文或中文均可
"""
        return prompt
    
    def _parse_response(self, content: str, language: str) -> List[RawFinding]:
        """解析 LLM 响应"""
        findings = []
        
        try:
            # 尝试解析 JSON
            data = json.loads(content)
            
            if "findings" in data and isinstance(data["findings"], list):
                for item in data["findings"]:
                    finding = self._create_finding(item, language)
                    if finding:
                        findings.append(finding)
            
        except json.JSONDecodeError:
            # 如果 JSON 解析失败，尝试其他解析方式
            findings = self._parse_fallback(content, language)
        
        return findings
    
    def _create_finding(self, item: Dict[str, Any], language: str) -> Optional[RawFinding]:
        """从解析结果创建 RawFinding 对象"""
        try:
            # 标准化严重程度
            severity = item.get("severity", "INFO").upper()
            if severity in ["高危", "HIGH"]:
                severity = "ERROR"
            elif severity in ["中危", "MEDIUM"]:
                severity = "WARN"
            elif severity in ["低危", "LOW"]:
                severity = "INFO"
            
            return RawFinding(
                id=str(uuid.uuid4())[:8],
                rule_id=item.get("rule_id", f"AI_{item.get('type', 'UNKNOWN').replace(' ', '_').upper()}"),
                type=item.get("type", "Unknown"),
                severity=severity,
                confidence=item.get("confidence", "medium").lower(),
                file_path=f"ai_scan_{language}.py",
                start_line=item.get("line", 0),
                message=item.get("message", "AI detected vulnerability"),
                cwe=item.get("cwe", ""),
                engine="ai_scanner",
                metadata={
                    "suggestion": item.get("suggestion", ""),
                    "source": "ai_autonomous_scan"
                }
            )
        except Exception as e:
            print(f"Error creating finding: {e}")
            return None
    
    def _parse_fallback(self, content: str, language: str) -> List[RawFinding]:
        """JSON 解析失败时的备用解析方法"""
        findings = []
        
        # 简单的文本解析逻辑
        lines = content.strip().split('\n')
        current_finding = {}
        
        for line in lines:
            line = line.strip()
            
            if '漏洞类型' in line or 'Type:' in line:
                current_finding['type'] = self._extract_value(line)
            elif '风险等级' in line or 'Severity:' in line:
                current_finding['severity'] = self._extract_value(line)
            elif '位置' in line or 'Line:' in line:
                try:
                    current_finding['line'] = int(self._extract_value(line))
                except ValueError:
                    current_finding['line'] = 0
            elif '描述' in line or 'Description:' in line:
                current_finding['message'] = self._extract_value(line)
            elif '建议' in line or 'Suggestion:' in line:
                current_finding['suggestion'] = self._extract_value(line)
            elif line.startswith('-') and current_finding:
                # 新的漏洞项
                finding = self._create_finding(current_finding, language)
                if finding:
                    findings.append(finding)
                current_finding = {}
        
        # 添加最后一个
        if current_finding:
            finding = self._create_finding(current_finding, language)
            if finding:
                findings.append(finding)
        
        return findings
    
    def _extract_value(self, line: str) -> str:
        """从行中提取值"""
        # 尝试多种分隔符
        separators = [':', '：', '-', '—']
        for sep in separators:
            if sep in line:
                parts = line.split(sep, 1)
                if len(parts) > 1:
                    return parts[1].strip()
        return line.strip()
