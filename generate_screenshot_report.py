#!/usr/bin/env python3
"""
HTML截图报告生成器
用于生成《作品测试与分析》章节的测试截图报告
包含所有可直接截图的测试用例
"""

import os
import subprocess
import sys

TEST_CASES = {
    "Agent核心模块测试": [
        {"id": "TC-AG-001", "name": "BaseAgent基类初始化", "test_file": "tests/test_agents/test_smoke.py"},
        {"id": "TC-AG-002", "name": "Agent状态管理", "test_file": "tests/test_agents/test_smoke.py"},
        {"id": "TC-AG-003", "name": "Orchestrator任务派发", "test_file": "tests/test_core/test_smoke.py"},
        {"id": "TC-AG-004", "name": "ReconAgent项目扫描", "test_file": "tests/test_recon_agent.py"},
        {"id": "TC-AG-005", "name": "AnalysisAgent漏洞检测", "test_file": "tests/test_analysis_agent_with_mock_llm.py"},
        {"id": "TC-AG-006", "name": "JudgeAgent PoC验证", "test_file": "tests/test_analysis_agent_with_mock_llm.py"},
        {"id": "TC-AG-007", "name": "Agent间任务交接", "test_file": "tests/test_core/test_smoke.py"},
        {"id": "TC-AG-008", "name": "熔断器机制", "test_file": "tests/test_core/test_smoke.py"},
        {"id": "TC-AG-009", "name": "重试机制", "test_file": "tests/test_core/test_smoke.py"},
        {"id": "TC-AG-010", "name": "速率限制器", "test_file": "tests/test_core/test_smoke.py"},
    ],
    "静态分析引擎测试": [
        {"id": "TC-SA-001", "name": "Pattern规则引擎", "test_file": "tests/test_analyzers/test_smoke.py"},
        {"id": "TC-SA-002", "name": "AST规则引擎", "test_file": "run_ast_test_demo.py"},
        {"id": "TC-SA-003", "name": "污点分析引擎", "test_file": "run_taint_test_demo.py"},
        {"id": "TC-SA-004", "name": "Python分析器", "test_file": "tests/test_python_analyzer.py"},
        {"id": "TC-SA-005", "name": "JavaScript分析器", "test_file": "tests/test_js_analyzer.py"},
        {"id": "TC-SA-006", "name": "SmartScan批量扫描", "test_file": "tests/test_ingest.py"},
        # TC-SA-007, TC-SA-008 删除
    ],
    "LLM集成模块测试": [
        {"id": "TC-LLM-001", "name": "LLM适配器初始化", "test_file": "tests/test_llm_init.py"},
        {"id": "TC-LLM-002", "name": "LLM调用测试", "test_file": "tests/test_llm_client.py"},
        {"id": "TC-LLM-003", "name": "流式输出测试", "test_file": "tests/test_llm_client.py"},
        {"id": "TC-LLM-004", "name": "Token计数测试", "test_file": "tests/test_llm_client.py"},
        {"id": "TC-LLM-005", "name": "Prompt缓存测试", "test_file": "tests/test_llm_client.py"},
        {"id": "TC-LLM-006", "name": "多Provider适配", "test_file": "tests/test_llm_client_rule_mode.py"},
        {"id": "TC-LLM-007", "name": "LLM错误处理", "test_file": "tests/test_llm_client.py"},
        {"id": "TC-LLM-008", "name": "JSON解析测试", "test_file": "tests/test_llm_client.py"},
    ],
    "API接口测试": [
        {"id": "TC-API-001", "name": "健康检查接口", "test_file": "tests/test_scan_api.py"},
        {"id": "TC-API-002", "name": "扫描任务创建", "test_file": "tests/test_scan_api.py"},
        {"id": "TC-API-003", "name": "扫描结果查询", "test_file": "tests/test_scan_api.py"},
        {"id": "TC-API-004", "name": "报告生成接口", "test_file": "tests/test_scan_api.py"},
        {"id": "TC-API-005", "name": "SSE事件流接口", "test_file": "tests/test_scan_api.py"},
        {"id": "TC-API-006", "name": "用户认证接口", "test_file": "tests/test_scan_api.py"},
        {"id": "TC-API-007", "name": "项目管理接口", "test_file": "tests/test_scan_api.py"},
        {"id": "TC-API-008", "name": "并发请求测试", "test_file": "tests/test_scan_api.py"},
    ],
    "沙箱验证模块测试": [
        {"id": "TC-SB-001", "name": "沙箱容器启动", "test_file": "test_docker_sandbox.py"},
        {"id": "TC-SB-002", "name": "Python PoC执行", "test_file": "test_docker_sandbox.py"},
        # TC-SB-003 删除
        {"id": "TC-SB-004", "name": "沙箱隔离验证", "test_file": "test_docker_sandbox.py"},
        {"id": "TC-SB-005", "name": "资源限制测试", "test_file": "test_docker_sandbox.py"},
        {"id": "TC-SB-006", "name": "超时处理测试", "test_file": "test_docker_sandbox.py"},
        {"id": "TC-SB-007", "name": "结果分析测试", "test_file": "test_docker_sandbox.py"},
        {"id": "TC-SB-008", "name": "容器清理测试", "test_file": "test_docker_sandbox.py"},
    ],
    "报告生成模块测试": [
        {"id": "TC-RP-001", "name": "JSON报告生成", "test_file": "tests/test_report/test_smoke.py"},
        {"id": "TC-RP-002", "name": "Markdown报告生成", "test_file": "tests/test_report/test_smoke.py"},
        {"id": "TC-RP-003", "name": "HTML报告生成", "test_file": "tests/test_report/test_smoke.py"},
        # TC-RP-004 删除
        {"id": "TC-RP-005", "name": "报告内容完整性", "test_file": "tests/test_report/test_smoke.py"},
        {"id": "TC-RP-006", "name": "CWE/CVE关联", "test_file": "tests/test_report/test_smoke.py"},
        {"id": "TC-RP-007", "name": "证据链展示", "test_file": "tests/test_evidence_builder.py"},
        # TC-RP-008 删除
    ],
    "安全机制测试": [
        {"id": "TC-SEC-001", "name": "输入验证测试", "test_file": "tests/test_core/test_smoke.py"},
        {"id": "TC-SEC-002", "name": "路径遍历防护", "test_file": "tests/test_core/test_smoke.py"},
        {"id": "TC-SEC-003", "name": "权限控制测试", "test_file": "tests/test_core/test_smoke.py"},
        {"id": "TC-SEC-004", "name": "数据加密测试", "test_file": "tests/test_core/test_smoke.py"},
        {"id": "TC-SEC-005", "name": "JWT Token验证", "test_file": "tests/test_core/test_smoke.py"},
        {"id": "TC-SEC-006", "name": "SQL注入防护", "test_file": "tests/test_scan_api.py"},
        {"id": "TC-SEC-007", "name": "XSS防护测试", "test_file": "tests/test_scan_api.py"},
        {"id": "TC-SEC-008", "name": "敏感信息泄露检测", "test_file": "tests/test_core/test_smoke.py"},
    ],
}

def run_test(test_file):
    """运行单个测试文件并返回输出"""
    try:
        if test_file.startswith("tests/"):
            # pytest测试
            result = subprocess.run(
                [sys.executable, "-m", "pytest", test_file, "-v", "--tb=short", "-x"],
                capture_output=True,
                text=True,
                timeout=120
            )
        else:
            # 直接运行演示脚本
            result = subprocess.run(
                [sys.executable, test_file],
                capture_output=True,
                text=True,
                timeout=60
            )
        return result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        return "测试超时"
    except Exception as e:
        return f"测试执行失败: {str(e)}"

def generate_html():
    """生成HTML报告"""
    html_content = """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>测试截图报告 - 作品测试与分析</title>
    <style>
        body {
            font-family: 'Microsoft YaHei', 'PingFang SC', sans-serif;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }
        .container {
            max-width: 900px;
            margin: 0 auto;
            background-color: white;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            overflow: hidden;
        }
        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 20px 30px;
            text-align: center;
        }
        .header h1 {
            margin: 0;
            font-size: 24px;
        }
        .header p {
            margin: 5px 0 0;
            font-size: 14px;
            opacity: 0.9;
        }
        .module {
            margin: 0;
            padding: 0;
            border-bottom: 1px solid #eee;
        }
        .module:last-child {
            border-bottom: none;
        }
        .module-title {
            background-color: #f8f9fa;
            padding: 15px 30px;
            margin: 0;
            font-size: 18px;
            color: #333;
            border-left: 4px solid #667eea;
        }
        .test-case {
            padding: 20px 30px;
            border-bottom: 1px dashed #ddd;
        }
        .test-case:last-child {
            border-bottom: none;
        }
        .test-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 15px;
        }
        .test-id {
            font-weight: bold;
            color: #667eea;
            font-size: 16px;
        }
        .test-name {
            font-size: 15px;
            color: #333;
            margin-left: 10px;
        }
        .test-file {
            font-size: 12px;
            color: #999;
            background-color: #f5f5f5;
            padding: 4px 10px;
            border-radius: 4px;
        }
        .test-content {
            background-color: #fafafa;
            border-radius: 6px;
            padding: 15px;
            font-family: 'Consolas', 'Monaco', monospace;
            font-size: 13px;
            line-height: 1.6;
            white-space: pre-wrap;
            word-wrap: break-word;
            color: #333;
            overflow-x: auto;
        }
        .success {
            color: #28a745;
        }
        .error {
            color: #dc3545;
        }
        .info {
            color: #17a2b8;
        }
        .screenshot-tip {
            margin-top: 10px;
            padding: 10px;
            background-color: #fff3cd;
            border-left: 4px solid #ffc107;
            font-size: 12px;
            color: #856404;
        }
        .footer {
            background-color: #f8f9fa;
            padding: 15px 30px;
            text-align: center;
            font-size: 12px;
            color: #666;
        }
        @media print {
            body {
                background: white;
            }
            .container {
                box-shadow: none;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>测试截图报告</h1>
            <p>第十九届全国大学生信息安全竞赛作品赛 - 作品测试与分析</p>
        </div>
"""
    
    total_tests = 0
    for module_name, test_cases in TEST_CASES.items():
        html_content += f"""
        <div class="module">
            <h2 class="module-title">📋 {module_name}</h2>
"""
        for test_case in test_cases:
            total_tests += 1
            test_id = test_case["id"]
            test_name = test_case["name"]
            test_file = test_case["test_file"]
            
            html_content += f"""
            <div class="test-case">
                <div class="test-header">
                    <div>
                        <span class="test-id">{test_id}</span>
                        <span class="test-name">{test_name}</span>
                    </div>
                    <span class="test-file">{test_file}</span>
                </div>
                <div class="test-content">
"""
            # 运行测试并获取输出
            output = run_test(test_file)
            # 转义HTML特殊字符
            output = output.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            html_content += output
            html_content += """
                </div>
                <div class="screenshot-tip">
                    💡 截图提示：此区域为测试执行结果，使用 Win+Shift+S 截取当前测试用例
                </div>
            </div>
"""
        html_content += """
        </div>
"""
    
    html_content += f"""
        <div class="footer">
            <p>共 {total_tests} 个测试用例 | 生成时间：自动生成</p>
        </div>
    </div>
</body>
</html>
"""
    return html_content

def main():
    print("正在生成测试截图报告...")
    html = generate_html()
    
    output_dir = "test_results"
    os.makedirs(output_dir, exist_ok=True)
    
    output_path = os.path.join(output_dir, "screenshot_report.html")
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
    
    print(f"✅ 测试截图报告已生成：{output_path}")
    print(f"📊 共包含 {sum(len(cases) for cases in TEST_CASES.values())} 个测试用例")
    print("💡 使用浏览器打开HTML文件，然后使用 Win+Shift+S 逐个截取测试用例截图")

if __name__ == "__main__":
    main()