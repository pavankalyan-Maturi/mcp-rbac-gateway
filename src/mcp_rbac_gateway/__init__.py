"""mcp-rbac-gateway: security, RBAC and audit gateway for MCP servers and AI agents."""

from __future__ import annotations

__version__ = "0.5.0"

from .approvals import (
    ApprovalRecord,
    ApprovalStatus,
    ApprovalStore,
    MemoryApprovalStore,
    PostgresApprovalStore,
    RedisApprovalStore,
    SqliteApprovalStore,
)
from .audit import (
    AuditEvent,
    AuditLog,
    AuditPage,
    ChainVerificationResult,
    create_audit_router,
)
from .config import SentinelConfig, load_config
from .context import CallContext, call_context, current_call_context
from .gateway import ResultCheck, Sentinel, ToolBlockedError, agent_context, current_agent
from .hitl import (
    ApprovalBroker,
    ApprovalConflict,
    ApprovalGate,
    ApprovalRequest,
    ApprovalResponse,
    Approver,
    AutoApprover,
    CallbackApprover,
    CLIApprover,
    WebhookApprover,
    create_approval_router,
)
from .limiter import CallLimiter, LimitHit
from .mcp import MemoryTaskStore, RedisTaskStore, RequestMeta, TaskRegistry, TaskStore
from .models import (
    AuditDecision,
    CallVerdict,
    Finding,
    PolicyAction,
    PolicyDecision,
    ScanResult,
    ToolDenial,
)
from .pins import ToolPin, ToolPins
from .policy import PolicyEngine
from .proxy import (
    DualHttpProxy,
    HttpProxy,
    MessageInterceptor,
    StatelessHttpProxy,
    StdioProxy,
    guard,
)
from .scanner import CallableClassifier, InjectionClassifier, Scanner
from .sync import run_sync

__all__ = [
    "ApprovalBroker",
    "ApprovalConflict",
    "ApprovalGate",
    "ApprovalRecord",
    "ApprovalRequest",
    "ApprovalResponse",
    "ApprovalStatus",
    "ApprovalStore",
    "Approver",
    "AuditDecision",
    "AuditEvent",
    "AuditLog",
    "AuditPage",
    "AutoApprover",
    "CallContext",
    "CallLimiter",
    "CLIApprover",
    "CallVerdict",
    "CallableClassifier",
    "CallbackApprover",
    "ChainVerificationResult",
    "Finding",
    "MemoryApprovalStore",
    "MemoryTaskStore",
    "DualHttpProxy",
    "HttpProxy",
    "InjectionClassifier",
    "LimitHit",
    "MessageInterceptor",
    "PolicyAction",
    "PolicyDecision",
    "PostgresApprovalStore",
    "PolicyEngine",
    "RedisApprovalStore",
    "RedisTaskStore",
    "RequestMeta",
    "ResultCheck",
    "ScanResult",
    "Scanner",
    "Sentinel",
    "SentinelConfig",
    "SqliteApprovalStore",
    "StatelessHttpProxy",
    "StdioProxy",
    "TaskRegistry",
    "TaskStore",
    "ToolBlockedError",
    "ToolDenial",
    "ToolPin",
    "ToolPins",
    "WebhookApprover",
    "__version__",
    "agent_context",
    "call_context",
    "create_approval_router",
    "create_audit_router",
    "current_agent",
    "current_call_context",
    "guard",
    "load_config",
    "run_sync",
]
