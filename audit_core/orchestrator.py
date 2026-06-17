"""
Audit orchestrator - main entry point for the audit pipeline.

The AuditOrchestrator coordinates the entire audit process:
1. Load code units from various sources
2. Run analyzers to detect vulnerabilities (with language-based routing)
3. Merge and deduplicate findings
4. Run agents to analyze findings (via AgentRuntime with error isolation)
5. Build evidence bundles
6. Generate final audit result

Pipeline Mode (Stage 2.2):
- Orchestrator can delegate to Pipeline for stage execution
- Each stage is independently testable and extensible
- New stages can be added without modifying the orchestrator
"""

import logging
from typing import Any

from audit_core.models import (
    CodeUnit, RawFinding, AgentHypothesis, AgentLog,
    JudgeDecision, EvidenceBundle, AuditSummary, AuditResult
)
from audit_core.registry import AnalyzerRegistry, build_default_registry
from audit_core.result_merger import merge_findings
from audit_core.agent_runtime import AgentRuntime
from audit_core.pipeline import Pipeline
from ingest.repo_loader import RepoLoader
from agents.registry import AgentRegistry, build_default_agent_registry

# AI Scanner imports
try:
    from llm.ai_scanner import AIScanner
    AI_SCANNER_AVAILABLE = True
except ImportError:
    AI_SCANNER_AVAILABLE = False

# Dynamic Validator imports
try:
    from llm.dynamic_validator import get_validator
    DYNAMIC_VALIDATOR_AVAILABLE = True
except ImportError:
    DYNAMIC_VALIDATOR_AVAILABLE = False

# AI Validation imports
try:
    from llm.ai_validation_decider import get_decider
    from llm.ai_test_generator import get_generator
    from llm.ai_result_analyzer import get_analyzer
    AI_VALIDATION_AVAILABLE = True
except ImportError:
    AI_VALIDATION_AVAILABLE = False


logger = logging.getLogger(__name__)


class AuditOrchestrator:
    """
    Main orchestrator for the audit pipeline.

    This is the primary entry point for new audit workflows.
    It coordinates all components to perform a complete security audit.

    Supports optional LLM integration:
    - Pass an LLMClientBase instance via llm_client parameter
    - Or pass a dict config via llm_config to auto-create a client
    - If neither is provided, agents use rule-based fallback (no API key needed)

    Error Isolation:
    - Uses AgentRuntime to wrap Agent calls with try/except
    - Agent failures are logged and don't crash the entire scan
    - Fallback outputs are generated for failed Agents

    Analyzer Routing:
    - Analyzers are routed by CodeUnit.language
    - Each analyzer only receives code_units of supported languages
    - Unknown language code_units are skipped (no analyzer runs on them)
    - Analyzer failures are logged but don't crash the scan
    """

    def __init__(
        self,
        registry: AnalyzerRegistry | None = None,
        agent_registry: AgentRegistry | None = None,
        pipeline: Pipeline | None = None,
        *,
        llm_client: Any | None = None,
        llm_config: dict[str, Any] | None = None,
        use_pipeline: bool = True,
    ):
        """
        Initialize the orchestrator.

        Args:
            registry: Optional analyzer registry (defaults to build_default_registry)
            agent_registry: Optional agent registry (defaults to build_default_agent_registry)
            pipeline: Optional Pipeline instance for stage-based execution
            llm_client: Optional LLMClientBase instance for LLM-powered analysis.
                        When provided, AnalysisAgent will use this client instead
                        of rule-based fallback.
            llm_config: Optional dict for creating an LLM client via factory.
                        Example: {"provider": "mock"} or {"provider": "openai", "api_key": "..."}
                        Ignored if llm_client is directly provided.
            use_pipeline: If True, use Pipeline for execution instead of inline _run_audit
        """
        self.registry = registry or build_default_registry()
        self.repo_loader = RepoLoader()

        # Resolve agent registry and obtain agents from it
        self.agent_registry = agent_registry or build_default_agent_registry()
        self.recon_agent = self.agent_registry.get_recon()
        self.judge_agent = self.agent_registry.get_judge()

        # Initialize AgentRuntime for error-isolated execution
        self.agent_runtime = AgentRuntime()

        # Resolve LLM client
        resolved_client = self._resolve_llm_client(llm_client, llm_config)
        self.analysis_agent = self.agent_registry.get_analysis()
        if self.analysis_agent is not None and hasattr(self.analysis_agent, 'set_llm_client'):
            self.analysis_agent.set_llm_client(resolved_client)
        self._llm_client = resolved_client

        # Pipeline mode (optional)
        self._use_pipeline = use_pipeline or (pipeline is not None)
        self._pipeline = pipeline
        
        # AI validation components
        self._decider = None
        self._generator = None
        self._analyzer = None
        if AI_VALIDATION_AVAILABLE:
            self._init_ai_validation(llm_client)

    @staticmethod
    def _resolve_llm_client(
        llm_client: Any | None,
        llm_config: dict[str, Any] | None,
    ) -> Any | None:
        """
        Resolve the LLM client from direct instance or config dict.

        Priority:
        1. Direct llm_client instance (if provided)
        2. Factory-created client from llm_config
        3. None (fallback mode)

        Args:
            llm_client: Direct LLMClientBase instance
            llm_config: Config dict for factory creation

        Returns:
            LLMClientBase instance or None
        """
        if llm_client is not None:
            return llm_client

        if llm_config is not None:
            try:
                from llm.base import LLMClientFactory
                provider = llm_config.get("provider", "mock")
                return LLMClientFactory.create(
                    provider=provider,
                    model=llm_config.get("model"),
                    api_key=llm_config.get("api_key"),
                    **{k: v for k, v in llm_config.items()
                       if k not in ("provider", "model", "api_key")}
                )
            except (ImportError, ValueError) as exc:
                logger.warning(
                    "Failed to create LLM client from config: %s. "
                    "Using fallback mode.", exc
                )
                return None

        return None

    def set_llm_client(self, client: Any) -> None:
        """
        Set or update the LLM client on the orchestrator and its agents.

        Args:
            client: LLMClientBase instance
        """
        self._llm_client = client
        if self.analysis_agent is not None and hasattr(self.analysis_agent, 'set_llm_client'):
            self.analysis_agent.set_llm_client(client)

    def get_llm_client(self) -> Any | None:
        """
        Get the current LLM client.

        Returns:
            Current LLMClientBase instance or None
        """
        return self._llm_client
    
    def _init_ai_validation(self, llm_client):
        """
        Initialize AI validation components.
        
        Args:
            llm_client: LLM client for AI-based validation
        """
        try:
            self._decider = get_decider(llm_client)
            self._generator = get_generator(llm_client)
            self._analyzer = get_analyzer(llm_client)
            logger.info("AI validation components initialized successfully")
        except Exception as e:
            logger.error(f"Failed to initialize AI validation components: {e}")
            self._decider = None
            self._generator = None
            self._analyzer = None

    def scan_code_with_dynamic_verification(
        self,
        code: str,
        language: str | None = None,
        dynamic_verification: str = "never"
    ) -> AuditResult:
        """
        Scan a code snippet with optional dynamic verification.
        
        Args:
            code: The code snippet to scan
            language: Optional language hint
            dynamic_verification: Verification mode: "never", "always", or "intelligent"
        
        Returns:
            AuditResult with findings and evidence (with optional validation info)
        """
        code_units = self.repo_loader.load_code_snippet(code, language)
        return self._run_audit_with_dynamic_verification(code_units, dynamic_verification)
    
    def scan_path_with_dynamic_verification(
        self,
        repo_path: str,
        dynamic_verification: str = "never"
    ) -> AuditResult:
        """
        Scan a local repository path with optional dynamic verification.
        
        Args:
            repo_path: Path to the repository
            dynamic_verification: Verification mode: "never", "always", or "intelligent"
        
        Returns:
            AuditResult with findings and evidence (with optional validation info)
        """
        code_units = self.repo_loader.load_local_repo(repo_path)
        return self._run_audit_with_dynamic_verification(code_units, dynamic_verification)
    
    def scan_with_dynamic_verification(
        self,
        *,
        input_type: str,
        code: str | None = None,
        repo_path: str | None = None,
        repo_url: str | None = None,
        language: str | None = None,
        dynamic_verification: str = "never"
    ) -> AuditResult:
        """
        Main scan entry point with dynamic verification support.
        
        Args:
            input_type: Type of input ('code', 'path', 'github')
            code: Code snippet (for input_type='code')
            repo_path: Local repo path (for input_type='path')
            repo_url: GitHub repo URL (for input_type='github')
            language: Optional language hint
            dynamic_verification: Verification mode: 
                - "never": No dynamic verification
                - "always": Verify all findings
                - "intelligent": AI decides which findings to verify
        
        Returns:
            AuditResult with findings and evidence
        """
        if input_type == "code":
            if code is None:
                raise ValueError("code is required for input_type='code'")
            return self.scan_code_with_dynamic_verification(code, language, dynamic_verification)
        
        elif input_type == "path":
            if repo_path is None:
                raise ValueError("repo_path is required for input_type='path'")
            return self.scan_path_with_dynamic_verification(repo_path, dynamic_verification)
        
        elif input_type == "github":
            if repo_url is None:
                raise ValueError("repo_url is required for input_type='github'")
            code_units = self.repo_loader.load_github_repo(repo_url)
            return self._run_audit_with_dynamic_verification(code_units, dynamic_verification)
        
        else:
            raise ValueError(f"Unknown input_type: {input_type}")
    
    def _run_audit_with_dynamic_verification(
        self,
        code_units: list[CodeUnit],
        dynamic_verification: str = "never",
        existing_result: AuditResult = None
    ) -> AuditResult:
        """
        Run audit with optional dynamic verification.
        
        Args:
            code_units: List of code units to analyze
            dynamic_verification: Verification mode: "never", "always", or "intelligent"
            existing_result: Optional existing AuditResult to verify instead of running new scan
        
        Returns:
            AuditResult with findings and evidence
        """
        # Use existing result if provided, otherwise run regular audit
        if existing_result:
            result = existing_result
            logger.info(f"Using existing result with {len(result.findings)} findings for verification")
        else:
            # First run regular audit
            result = self._run_audit(code_units)
        
        # Check if verification is requested
        if dynamic_verification == "never":
            return result
        
        logger.info(f"Running dynamic verification in '{dynamic_verification}' mode...")
        
        try:
            # Check if AI validation is available for intelligent mode
            if dynamic_verification == "intelligent":
                if not AI_VALIDATION_AVAILABLE or not self._decider:
                    logger.warning("AI validation not available, falling back to 'always' mode")
                    dynamic_verification = "always"
                else:
                    return self._run_intelligent_verification(result, code_units)
            
            # "always" mode - use traditional dynamic validator
            if DYNAMIC_VALIDATOR_AVAILABLE:
                validator = get_validator()
                
                if validator.is_available():
                    # Validate findings
                    validation_results = validator.validate_findings(result.findings, code_units)
                    
                    # Update findings with validation results
                    updated_findings = validator.update_findings_with_validation(
                        result.findings,
                        validation_results
                    )
                    
                    # Update result with validated findings
                    result.findings = updated_findings
                    
                    # Add validation metadata
                    validated_count = sum(1 for r in validation_results if r.get("validated", False))
                    verified_count = sum(1 for r in validation_results if r.get("verified", False))
                    
                    if result.metadata is None:
                        result.metadata = {}
                    result.metadata.update({
                        "dynamic_verification_mode": "always",
                        "dynamic_verification_enabled": True,
                        "validation_count": len(validation_results),
                        "validated_count": validated_count,
                        "verified_count": verified_count
                    })
                    
                    logger.info(f"Dynamic verification completed: {validated_count}/{len(validation_results)} validated, {verified_count} verified")
                else:
                    logger.warning("Dynamic verification requested but Docker sandbox not available")
                    if result.metadata is None:
                        result.metadata = {}
                    result.metadata.update({
                        "dynamic_verification_mode": "always",
                        "dynamic_verification_enabled": False,
                        "dynamic_verification_error": "Docker sandbox not available"
                    })
            else:
                logger.warning("Dynamic verification requested but validator not available")
                if result.metadata is None:
                    result.metadata = {}
                result.metadata.update({
                    "dynamic_verification_mode": "always",
                    "dynamic_verification_enabled": False,
                    "dynamic_verification_error": "Dynamic validator not available"
                })
            
        except Exception as e:
            logger.error(f"Error during dynamic verification: {e}")
            if result.metadata is None:
                result.metadata = {}
            result.metadata.update({
                "dynamic_verification_mode": dynamic_verification,
                "dynamic_verification_enabled": False,
                "dynamic_verification_error": str(e)
            })
        
        return result
    
    def _run_intelligent_verification(self, result: AuditResult, code_units: list[CodeUnit]) -> AuditResult:
        """
        Run intelligent AI-powered dynamic verification.
        
        Args:
            result: Initial audit result
            code_units: Code units for context
        
        Returns:
            AuditResult with AI-verified findings
        """
        logger.info("Running intelligent AI-powered verification...")
        
        validated_count = 0
        verified_count = 0
        skipped_count = 0
        
        # Initialize sandbox
        from docker.docker_sandbox import get_sandbox
        sandbox = get_sandbox()
        container_started = False
        
        try:
            # Start container for batch verification if Docker is available
            if sandbox.is_available() and code_units:
                # Use the language of the first code unit
                language = code_units[0].language if code_units else "python"
                container_started = sandbox.start_container(language=language)
                if container_started:
                    logger.info(f"Container started for batch verification (language: {language})")
            
            for finding in result.findings:
                # Find corresponding code unit
                code_unit = self._find_code_unit(code_units, finding.file_path)
                
                if not code_unit:
                    logger.debug(f"No code unit found for finding {finding.id}")
                    continue
                
                # AI decides whether to validate
                decision = self._decider.should_validate(finding, code_unit)
                
                if not decision["should_validate"]:
                    skipped_count += 1
                    if finding.metadata is None:
                        finding.metadata = {}
                    finding.metadata.update({
                        "dynamic_verification_decision": "skipped",
                        "decision_reason": decision["reason"],
                        "decision_confidence": decision["confidence"],
                        "decision_source": decision["source"]
                    })
                    continue
                
                # Generate test code
                test_code = self._generator.generate(finding, code_unit, decision["strategy"])
                
                # Execute in sandbox
                execution_result = None
                try:
                    if sandbox.is_available():
                        # Use container reuse if available
                        if container_started:
                            execution_result = sandbox.execute_in_container(
                                code=test_code,
                                language=code_unit.language
                            )
                        else:
                            execution_result = sandbox.execute_code(
                                code=test_code,
                                language=code_unit.language
                            )
                    else:
                        logger.warning("Docker sandbox not available, skipping execution")
                        continue
                except Exception as e:
                    logger.error(f"Failed to execute test code: {e}")
                    continue
                
                # AI analyzes the result
                analysis = self._analyzer.analyze(execution_result, finding, test_code)
                
                # Update finding with verification results
                validated_count += 1
                if analysis["is_vulnerable"]:
                    verified_count += 1
                
                if finding.metadata is None:
                    finding.metadata = {}
                finding.metadata.update({
                    "dynamic_verification_decision": "validated",
                    "decision_reason": decision["reason"],
                    "decision_confidence": decision["confidence"],
                    "decision_source": decision["source"],
                    "is_vulnerable": analysis["is_vulnerable"],
                    "verification_confidence": analysis["confidence"],
                    "verification_evidence": analysis["evidence"],
                    "verification_source": analysis["source"],
                    "poc": analysis["poc"]
                })
        
        finally:
            # Clean up container
            if container_started:
                sandbox.stop_container()
                logger.info("Container stopped after batch verification")
        
        # Update result metadata
        if result.metadata is None:
            result.metadata = {}
        result.metadata.update({
            "dynamic_verification_mode": "intelligent",
            "dynamic_verification_enabled": True,
            "total_findings": len(result.findings),
            "validated_count": validated_count,
            "verified_count": verified_count,
            "skipped_count": skipped_count,
            "container_reused": container_started
        })
        
        logger.info(f"Intelligent verification completed: {validated_count} validated, {verified_count} verified, {skipped_count} skipped")
        
        return result

    def scan_path(self, repo_path: str) -> AuditResult:
        """
        Scan a local repository path.

        Args:
            repo_path: Path to the repository

        Returns:
            AuditResult with findings and evidence
        """
        code_units = self.repo_loader.load_local_repo(repo_path)
        return self._run_audit(code_units)

    def scan_github(self, repo_url: str, branch: str | None = None) -> AuditResult:
        """
        Scan a GitHub repository.

        Args:
            repo_url: GitHub repository URL
            branch: Optional branch name

        Returns:
            AuditResult with findings and evidence
        """
        code_units = self.repo_loader.load_github_repo(repo_url, branch)
        return self._run_audit(code_units)

    def scan(
        self,
        *,
        input_type: str,
        code: str | None = None,
        repo_path: str | None = None,
        repo_url: str | None = None,
        language: str | None = None
    ) -> AuditResult:
        """
        Main scan entry point.

        Args:
            input_type: Type of input ('code', 'path', 'github')
            code: Code snippet (for input_type='code')
            repo_path: Local repo path (for input_type='path')
            repo_url: GitHub repo URL (for input_type='github')
            language: Optional language hint

        Returns:
            AuditResult with findings and evidence
        """
        if input_type == "code":
            if code is None:
                raise ValueError("code is required for input_type='code'")
            return self.scan_code(code, language)

        elif input_type == "path":
            if repo_path is None:
                raise ValueError("repo_path is required for input_type='path'")
            return self.scan_path(repo_path)

        elif input_type == "github":
            if repo_url is None:
                raise ValueError("repo_url is required for input_type='github'")
            return self.scan_github(repo_url)

        else:
            raise ValueError(f"Unknown input_type: {input_type}")

    def scan_with_ai_autonomous(
        self,
        code: str,
        language: str = "python",
        dynamic_verification: str = "never"
    ) -> AuditResult:
        """
        Scan code using AI autonomous scanning with optional dynamic verification.
        
        This method uses LLM to directly analyze code and discover vulnerabilities.
        Optionally validates findings using Docker sandbox.
        
        Args:
            code: Code snippet to scan
            language: Programming language (default: python)
            dynamic_verification: Verification mode: "never", "always", or "intelligent"
        
        Returns:
            AuditResult with AI-discovered findings (with optional validation)
        """
        if not AI_SCANNER_AVAILABLE:
            logger.warning("AI Scanner not available, falling back to regular scan")
            return self.scan_code_with_dynamic_verification(code, language, dynamic_verification)
        
        if self._llm_client is None:
            logger.warning("LLM client not set, falling back to regular scan")
            return self.scan_code_with_dynamic_verification(code, language, dynamic_verification)
        
        # Initialize AI scanner
        ai_scanner = AIScanner(self._llm_client)
        
        # Run comprehensive scan
        results = ai_scanner.analyze_and_report(code, language)
        
        # Build initial AuditResult
        summary = AuditSummary(
            total_code_units=1,
            total_findings=len(results['findings']),
            total_evidence_bundles=0,
            risk_score=self._calculate_risk_score(results['findings']),
            languages=[language],
            scanned_files=["<ai_scan>"]
        )
        
        result = AuditResult(
            summary=summary,
            findings=results['findings'],
            evidence=[],
            agent_logs=[],
            metadata={
                'analysis_method': 'ai_autonomous',
                'ai_findings_count': results['summary']['ai_findings_count']
            }
        )
        
        # Apply dynamic verification if requested
        if dynamic_verification != "never":
            code_unit = CodeUnit(
                path=f"ai_scan_{language}.py",
                content=code,
                language=language,
                start_line=1,
                end_line=len(code.split('\n'))
            )
            result = self._run_audit_with_dynamic_verification([code_unit], dynamic_verification, existing_result=result)
            # Preserve AI metadata
            if result.metadata is None:
                result.metadata = {}
            result.metadata['analysis_method'] = 'ai_autonomous_with_verification'
            result.metadata['ai_findings_count'] = results['summary']['ai_findings_count']
        
        return result
    
    def scan_code_units_with_ai_autonomous(
        self,
        code_units: list[CodeUnit],
        dynamic_verification: str = "never"
    ) -> AuditResult:
        """
        Scan multiple code units using AI autonomous scanning with optional dynamic verification.
        
        This method uses LLM to directly analyze code units and discover vulnerabilities.
        Optionally validates findings using Docker sandbox.
        
        Args:
            code_units: List of code units to scan
            dynamic_verification: Verification mode: "never", "always", or "intelligent"
        
        Returns:
            AuditResult with AI-discovered findings (with optional validation)
        """
        if not AI_SCANNER_AVAILABLE:
            logger.warning("AI Scanner not available, falling back to regular scan")
            return self._run_audit_with_dynamic_verification(code_units, dynamic_verification)
        
        if self._llm_client is None:
            logger.warning("LLM client not set, falling back to regular scan")
            return self._run_audit_with_dynamic_verification(code_units, dynamic_verification)
        
        # Initialize AI scanner
        ai_scanner = AIScanner(self._llm_client)
        
        all_findings = []
        all_agent_logs: list[AgentLog] = []
        languages_set = set()
        scanned_files = []
        
        # Scan each code unit
        for code_unit in code_units:
            if not code_unit.content or not code_unit.content.strip():
                continue
            
            language = code_unit.language or "python"
            languages_set.add(language)
            scanned_files.append(code_unit.path)
            
            # Run AI scan for this code unit
            print(f"[AI Autonomous] Scanning {code_unit.path} ({language})...")
            results = ai_scanner.analyze_and_report(code_unit.content, language)
            
            # Update file_path for each finding
            for finding in results['findings']:
                finding.file_path = code_unit.path
                finding.start_line = finding.start_line + code_unit.start_line - 1 if finding.start_line > 0 else code_unit.start_line
                all_findings.append(finding)
            
            all_agent_logs.append(AgentLog(
                agent_name="ai_autonomous_scanner",
                stage="scan",
                message=f"Scanned {code_unit.path}: found {len(results['findings'])} potential vulnerabilities",
                level="info"
            ))
            
            print(f"[AI Autonomous] {code_unit.path}: found {len(results['findings'])} findings")
        
        # Calculate summary
        summary = AuditSummary(
            total_code_units=len(code_units),
            total_findings=len(all_findings),
            total_evidence_bundles=0,
            risk_score=self._calculate_risk_score(all_findings),
            languages=list(languages_set),
            scanned_files=scanned_files
        )
        
        # Count AI findings
        ai_count = sum(1 for f in all_findings if f.metadata.get('source') == 'ai_scan')
        
        result = AuditResult(
            summary=summary,
            findings=all_findings,
            evidence=[],
            agent_logs=all_agent_logs,
            metadata={
                'analysis_method': 'ai_autonomous',
                'ai_findings_count': ai_count
            }
        )
        
        # Apply dynamic verification if requested
        if dynamic_verification != "never" and result.findings:
            result = self._run_audit_with_dynamic_verification(code_units, dynamic_verification, existing_result=result)
            # Preserve AI metadata
            if result.metadata is None:
                result.metadata = {}
            result.metadata['analysis_method'] = 'ai_autonomous_with_verification'
            result.metadata['ai_findings_count'] = ai_count
        
        return result
    
    def _calculate_risk_score(self, findings) -> float:
        """Calculate overall risk score from findings."""
        if not findings:
            return 0.0
        
        severity_weights = {'ERROR': 1.0, 'WARN': 0.5, 'INFO': 0.2}
        confidence_weights = {'high': 1.0, 'medium': 0.7, 'low': 0.4}
        
        total_score = 0.0
        max_score = 0.0
        
        for finding in findings:
            severity_weight = severity_weights.get(finding.severity, 0.5)
            confidence_weight = confidence_weights.get(finding.confidence, 0.7)
            total_score += severity_weight * confidence_weight * 100
            max_score += 100
        
        return total_score / max_score if max_score > 0 else 0.0

    def _group_code_units_by_language(
        self,
        code_units: list[CodeUnit]
    ) -> dict[str, list[CodeUnit]]:
        """
        Group code units by their language.

        Args:
            code_units: List of code units to group

        Returns:
            Dictionary mapping language to list of code units
        """
        groups: dict[str, list[CodeUnit]] = {}

        for unit in code_units:
            language = unit.language.lower() if unit.language else "unknown"

            if language not in groups:
                groups[language] = []
            groups[language].append(unit)

        return groups

    def _run_analyzers(
        self,
        code_units: list[CodeUnit]
    ) -> tuple[list[RawFinding], dict[str, Any]]:
        """
        Run analyzers with language-based routing and error isolation.

        This method:
        1. Groups code_units by language
        2. For each language, gets appropriate analyzers
        3. Runs each analyzer only on code_units of supported languages
        4. Handles analyzer exceptions gracefully
        5. Records analyzer errors in metadata

        Args:
            code_units: List of code units to analyze

        Returns:
            Tuple of (findings, analyzer_metadata)
            - findings: List of all RawFinding objects
            - analyzer_metadata: Dict with analyzer execution info and errors
        """
        all_findings: list[RawFinding] = []
        analyzer_metadata: dict[str, Any] = {
            "analyzer_runs": [],
            "analyzer_errors": [],
            "skipped_languages": [],
        }

        # Group code units by language
        language_groups = self._group_code_units_by_language(code_units)

        # Process each language group
        for language, units in language_groups.items():
            # Skip unknown language - no analyzer should run on it
            if language == "unknown":
                logger.warning(
                    "Skipping %d code units with unknown language. "
                    "No analyzers will run on these.",
                    len(units)
                )
                analyzer_metadata["skipped_languages"].append({
                    "language": "unknown",
                    "code_unit_count": len(units),
                    "reason": "No analyzer supports 'unknown' language"
                })
                continue

            # Get analyzers for this language
            analyzers = self.registry.get_analyzers_for_language(language)

            if not analyzers:
                logger.warning(
                    "No analyzers found for language '%s'. "
                    "Skipping %d code units.",
                    language, len(units)
                )
                analyzer_metadata["skipped_languages"].append({
                    "language": language,
                    "code_unit_count": len(units),
                    "reason": "No registered analyzer supports this language"
                })
                continue

            # Run each analyzer on the language-specific code units
            for analyzer in analyzers:
                analyzer_run_info = {
                    "analyzer_name": analyzer.name,
                    "language": language,
                    "code_unit_count": len(units),
                    "success": True,
                    "finding_count": 0,
                }

                try:
                    findings = analyzer.analyze(units)
                    all_findings.extend(findings)
                    analyzer_run_info["finding_count"] = len(findings)

                except Exception as exc:
                    # Analyzer failed - log and continue
                    analyzer_run_info["success"] = False
                    analyzer_run_info["error_type"] = type(exc).__name__
                    analyzer_run_info["error_message"] = str(exc)

                    analyzer_metadata["analyzer_errors"].append({
                        "analyzer_name": analyzer.name,
                        "language": language,
                        "error_type": type(exc).__name__,
                        "error_message": str(exc),
                        "code_unit_count": len(units),
                    })

                    logger.warning(
                        "Analyzer '%s' failed for language '%s': %s. "
                        "Continuing with other analyzers.",
                        analyzer.name, language, exc
                    )

                analyzer_metadata["analyzer_runs"].append(analyzer_run_info)

        return all_findings, analyzer_metadata

    def _run_audit(self, code_units: list[CodeUnit]) -> AuditResult:
        """
        Run the full audit pipeline with error-isolated Agent execution.

        Supports two modes:
        1. Pipeline mode: Delegates to Pipeline for stage-based execution
        2. Inline mode: Executes stages directly in this method

        Args:
            code_units: List of code units to analyze

        Returns:
            Complete AuditResult
        """
        if self._use_pipeline:
            return self._run_audit_pipeline(code_units)
        return self._run_audit_inline(code_units)

    def _run_audit_pipeline(self, code_units: list[CodeUnit]) -> AuditResult:
        """
        Run audit using Pipeline (stage-based execution).

        Args:
            code_units: List of code units to analyze

        Returns:
            Complete AuditResult
        """
        pipeline = self._pipeline or Pipeline.build_default_pipeline(
            analyzer_registry=self.registry,
            agent_registry=self.agent_registry,
            agent_runtime=self.agent_runtime,
        )
        return pipeline.run(code_units)

    def _run_audit_inline(self, code_units: list[CodeUnit]) -> AuditResult:
        """
        Run audit inline (original implementation).

        This is the legacy execution path that runs all steps
        directly in this method. Kept for backward compatibility.

        Args:
            code_units: List of code units to analyze

        Returns:
            Complete AuditResult
        """
        all_agent_logs: list[AgentLog] = []

        # Step 1: Run recon agent via AgentRuntime (with error isolation)
        recon_result = self.agent_runtime.run_recon(self.recon_agent, code_units)
        recon_hypotheses: list[AgentHypothesis] = (
            recon_result.output if isinstance(recon_result.output, list) else []
        )
        all_agent_logs.extend(recon_result.logs)

        # Step 2: Run analyzers with language-based routing
        all_findings, analyzer_metadata = self._run_analyzers(code_units)

        # Step 3: Merge findings
        merged_findings = merge_findings(all_findings)

        # Step 4: Process each finding with agents (via AgentRuntime)
        evidence_bundles: list[EvidenceBundle] = []

        for finding in merged_findings:
            # Find corresponding code unit
            code_unit = self._find_code_unit(code_units, finding.file_path)

            # Run analysis agent via AgentRuntime (with error isolation)
            analysis_result = self.agent_runtime.run_analysis(
                self.analysis_agent, finding, code_unit
            )
            hypothesis = (
                analysis_result.output
                if isinstance(analysis_result.output, AgentHypothesis)
                else None
            )
            all_agent_logs.extend(analysis_result.logs)

            # Prepare hypotheses for judge (include recon + analysis)
            hypotheses_for_judge: list[AgentHypothesis] = []
            # Add recon hypotheses that might be related to this finding
            for h in recon_hypotheses:
                if code_unit and code_unit.id in h.supporting_evidence_ids:
                    hypotheses_for_judge.append(h)
            # Add analysis hypothesis
            if hypothesis:
                hypotheses_for_judge.append(hypothesis)

            # Run judge agent via AgentRuntime (with error isolation)
            judge_result = self.agent_runtime.run_judge(
                self.judge_agent, finding, hypotheses_for_judge, None
            )
            judge_decision = (
                judge_result.output
                if isinstance(judge_result.output, JudgeDecision)
                else None
            )
            all_agent_logs.extend(judge_result.logs)

            # Build evidence bundle via AgentRuntime (with error isolation)
            evidence, evidence_logs = self.agent_runtime.build_evidence(
                finding=finding,
                code_unit=code_unit,
                hypotheses=hypotheses_for_judge,
                agent_logs=analysis_result.logs + judge_result.logs,
                judge_decision=judge_decision
            )
            all_agent_logs.extend(evidence_logs)

            # Only add evidence if it was successfully built
            if evidence is not None:
                evidence_bundles.append(evidence)

        # Step 5: Generate summary
        languages = list(set(u.language for u in code_units if u.language != "unknown"))
        scanned_files = [u.path for u in code_units]

        # Calculate overall risk score
        if evidence_bundles:
            risk_scores = [
                e.judge_decision.risk_score if e.judge_decision else 0
                for e in evidence_bundles
            ]
            overall_risk = sum(risk_scores) / len(risk_scores)
        else:
            overall_risk = 0

        summary = AuditSummary(
            total_code_units=len(code_units),
            total_findings=len(merged_findings),
            total_evidence_bundles=len(evidence_bundles),
            risk_score=overall_risk,
            languages=languages,
            scanned_files=scanned_files
        )

        # Step 6: Return result (include analyzer metadata)
        return AuditResult(
            summary=summary,
            findings=merged_findings,
            evidence=evidence_bundles,
            agent_logs=all_agent_logs,
            metadata={"analyzer_info": analyzer_metadata}
        )

    def _find_code_unit(self, code_units: list[CodeUnit], file_path: str) -> CodeUnit | None:
        """
        Find a code unit by file path.

        Args:
            code_units: List of code units to search
            file_path: Path to find

        Returns:
            Matching CodeUnit or None
        """
        for unit in code_units:
            if unit.path == file_path or unit.path.endswith(file_path):
                return unit
        return None