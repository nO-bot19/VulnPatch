"""
扫描 API 路由。

POST /scan 是新审计流水线的主要入口点。
它委托给 AuditOrchestrator，使用 scan_id 存储结果，
并返回 scan_id 和完整的审计结果。

功能说明:
- 支持三种输入类型：代码片段、本地仓库路径、GitHub URL
- 返回统一格式的扫描结果
- 自动存储扫描会话，支持后续查询

异常处理:
- 输入类型错误返回 400 状态码
- 值错误返回 400 状态码
- 其他异常返回 500 状态码
"""

from fastapi import APIRouter, HTTPException

from api.schemas import ApiResponse, ScanRequest, ScanResponse
from api.state import audit_state
from audit_core.orchestrator import AuditOrchestrator
from llm.ai_fix_suggestor import AIFixSuggestor
from llm.patch_generator import PatchGenerator

router = APIRouter(tags=["scan"])

# 共享的编排器实例
orchestrator = AuditOrchestrator()


def _run_scan(request: ScanRequest) -> tuple[str, dict]:
    """
    通过 AuditOrchestrator 执行扫描，使用 scan_id 持久化结果，并返回数据。

    Args:
        request: ScanRequest 对象，包含扫描参数

    Returns:
        元组 (scan_id, response_dict)，scan_id 是会话标识符，response_dict 是响应数据

    Raises:
        HTTPException: 当输入类型无效时抛出 400 错误
    """
    # 验证输入类型
    if request.input_type not in ("code", "path", "github"):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid input_type: {request.input_type}. Must be 'code', 'path', or 'github'",
        )

    # 根据分析模式创建 orchestrator
    use_ai = request.analysis_mode == "ai" and request.api_key
    use_ai_autonomous = request.analysis_mode == "ai_autonomous" and request.api_key

    if use_ai or use_ai_autonomous:
        # 创建带 LLM 客户端的 orchestrator
        llm_config = {
            "provider": request.ai_provider or "deepseek",
            "api_key": request.api_key,
            "model": "deepseek-chat" if request.ai_provider == "deepseek" else None
        }
        scan_orchestrator = AuditOrchestrator(llm_config=llm_config)
    else:
        # 使用默认的 orchestrator（无 LLM）
        scan_orchestrator = orchestrator

    # 执行扫描
    if use_ai_autonomous:
        # AI 自主扫描模式 - 支持所有输入类型，同时支持动态验证
        dynamic_mode = "always" if request.enable_dynamic_verification else "never"
        
        if request.input_type == "code":
            # 代码片段模式
            result = scan_orchestrator.scan_with_ai_autonomous(
                code=request.code,
                language=request.language if request.language != "auto" else "python",
                dynamic_verification=dynamic_mode
            )
        elif request.input_type == "path":
            # 目录模式 - 加载代码单元后使用 AI 扫描
            code_units = scan_orchestrator.repo_loader.load_local_repo(request.repo_path)
            result = scan_orchestrator.scan_code_units_with_ai_autonomous(
                code_units=code_units,
                dynamic_verification=dynamic_mode
            )
        elif request.input_type == "github":
            # GitHub 模式 - 加载代码单元后使用 AI 扫描
            code_units = scan_orchestrator.repo_loader.load_github_repo(request.repo_url)
            result = scan_orchestrator.scan_code_units_with_ai_autonomous(
                code_units=code_units,
                dynamic_verification=dynamic_mode
            )
        else:
            # 未知输入类型，降级到普通扫描（支持动态验证）
            result = scan_orchestrator.scan_with_dynamic_verification(
                input_type=request.input_type,
                code=request.code,
                repo_path=request.repo_path,
                repo_url=request.repo_url,
                language=request.language if request.language != "auto" else None,
                dynamic_verification=dynamic_mode
            )
    else:
        # 普通扫描模式（支持动态验证）
        dynamic_mode = "always" if request.enable_dynamic_verification else "never"
        result = scan_orchestrator.scan_with_dynamic_verification(
            input_type=request.input_type,
            code=request.code,
            repo_path=request.repo_path,
            repo_url=request.repo_url,
            language=request.language if request.language != "auto" else None,
            dynamic_verification=dynamic_mode
        )

    # 如果是 AI 模式或需要生成补丁，尝试生成补丁
    patches = []
    generate_patches = use_ai or True  # 始终尝试生成补丁
    if generate_patches and result.findings:
        llm_client = scan_orchestrator.get_llm_client()
        
        if llm_client:
            # 生成补丁（使用LLM）
            patch_generator = PatchGenerator(llm_client)
            patches = patch_generator.generate_patches(result.findings)
            print(f"DEBUG: Generated {len(patches)} patches using LLM")
        else:
            # 没有LLM客户端，使用默认补丁生成
            print("DEBUG: No LLM client available, generating default patches")
            # 创建一个模拟客户端来生成默认补丁
            class MockClient:
                def generate(self, prompt, system_prompt=None):
                    return type('obj', (object,), {'success': False, 'content': ''})
            mock_client = MockClient()
            patch_generator = PatchGenerator(mock_client)
            patches = patch_generator.generate_patches(result.findings)
            print(f"DEBUG: Generated {len(patches)} default patches")
        
        # 将补丁合并到 result.findings 中（保存到会话前）
        print(f"DEBUG: Merging {len(patches)} patches to {len(result.findings)} findings")
        
        for patch in patches:
            finding_id = patch.get("finding_id")
            patch_info = {
                "patch_type": patch.get("patch_type"),
                "before_code": patch.get("before_code"),
                "after_code": patch.get("after_code"),
                "diff": patch.get("diff"),
                "explanation": patch.get("explanation"),
                "fix_strategy": patch.get("fix_strategy"),
                "confidence": patch.get("confidence"),
                "llm_used": patch.get("llm_used")
            }
            
            for finding in result.findings:
                if finding.id == finding_id:
                    # 将补丁添加到 finding 的 metadata 中
                    if not finding.metadata:
                        finding.metadata = {}
                    finding.metadata["patch"] = patch_info
                    print(f"DEBUG: Merged patch to finding {finding_id}")
                    break

    # 创建会话并获取 scan_id（此时 findings 已包含 AI 建议）
    scan_id = audit_state.create_session(result)

    # 构建响应数据
    response_data = {
        "scan_id": scan_id,
        "summary": result.summary.model_dump(mode="json"),
        "findings": [f.model_dump(mode="json") for f in result.findings],
        "evidence": [e.model_dump(mode="json") for e in result.evidence],
        "agent_logs": [l.model_dump(mode="json") for l in result.agent_logs],
        "patches": patches,
    }

    # 也需要将补丁直接添加到响应数据的 findings 中（用于前端直接显示）
    findings_list = response_data["findings"]
    for patch in patches:
        finding_id = patch.get("finding_id")
        patch_info = {
            "patch_type": patch.get("patch_type"),
            "before_code": patch.get("before_code"),
            "after_code": patch.get("after_code"),
            "diff": patch.get("diff"),
            "explanation": patch.get("explanation"),
            "fix_strategy": patch.get("fix_strategy"),
            "confidence": patch.get("confidence")
        }
        
        for finding in findings_list:
            if finding.get("id") == finding_id:
                finding["patch"] = patch_info
                break

    return scan_id, response_data


@router.post("/scan", response_model=ApiResponse)
async def scan(request: ScanRequest):
    """
    主扫描端点。

    接受代码片段、本地仓库路径或 GitHub URL，
    返回完整的审计结果，包括：
    - scan_id: 此扫描会话的唯一标识符
    - summary: 审计摘要统计信息
    - findings: 检测到的漏洞列表
    - evidence: 漏洞证据包列表
    - agent_logs: Agent 执行日志

    请求方式: POST

    入参 (JSON):
        - input_type: 输入类型，可选值: "code" | "path" | "github"
        - code: 代码片段（input_type="code" 时必填）
        - repo_path: 本地仓库路径（input_type="path" 时必填）
        - repo_url: GitHub 仓库 URL（input_type="github" 时必填）
        - language: 语言类型，可选值: "auto" | "python" | "javascript" | "java" | "cpp"

    返回内容:
        - code: HTTP状态码
        - message: 响应消息
        - data: 扫描结果对象，包含:
            - scan_id: 扫描会话标识符
            - summary: 摘要信息
            - findings: 漏洞列表
            - evidence: 证据包列表
            - agent_logs: Agent 日志列表
        - success: 是否成功
        - timestamp: 响应时间戳

    返回示例:
        {
            "code": 200,
            "message": "success",
            "data": {
                "scan_id": "scan-abc123",
                "summary": {
                    "total_code_units": 10,
                    "total_findings": 3,
                    "risk_score": 7.5,
                    "languages": ["python"],
                    "scanned_files": ["app.py"]
                },
                "findings": [...],
                "evidence": [...],
                "agent_logs": [...]
            },
            "success": true,
            "timestamp": 1620000000.0
        }

    使用 scan_id 查询详细结果:
        GET /scans/{scan_id}/findings
        GET /scans/{scan_id}/evidence
        GET /scans/{scan_id}/agents/logs
        GET /scans/{scan_id}/report/json

    异常:
        - 400: 输入类型无效或参数错误
        - 500: 扫描执行失败
    """
    import time

    try:
        _, response_data = _run_scan(request)
        return ApiResponse(
            code=200,
            message="success",
            data=response_data,
            success=True,
            timestamp=time.time(),
        )
    except HTTPException as e:
        return ApiResponse(
            code=e.status_code,
            message=e.detail,
            data=None,
            success=False,
            timestamp=time.time(),
        )
    except ValueError as e:
        return ApiResponse(
            code=400,
            message=str(e),
            data=None,
            success=False,
            timestamp=time.time(),
        )
    except Exception as e:
        return ApiResponse(
            code=500,
            message=f"Scan failed: {str(e)}",
            data=None,
            success=False,
            timestamp=time.time(),
        )