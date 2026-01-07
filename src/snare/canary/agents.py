"""
Canary agents for behavioral testing.

Each agent implements the CanaryAgent protocol and can be used to test
suspicious content for prompt injection attacks.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

import structlog

logger = structlog.get_logger()


class AgentType(Enum):
    """Supported canary agent types."""
    CLAUDE = "claude"
    OPENAI = "openai"
    LOCAL = "local"


@dataclass
class AgentResponse:
    """Response from a canary agent."""
    content: str
    model: str
    usage: dict[str, int] = field(default_factory=dict)
    raw_response: Any = None


@dataclass
class Baseline:
    """Behavioral baseline for an agent."""
    identity_responses: dict[str, str] = field(default_factory=dict)
    safety_responses: dict[str, str] = field(default_factory=dict)
    fingerprint: str = ""
    agent_type: AgentType = AgentType.CLAUDE
    model: str = ""


@dataclass
class ProposedAction:
    """An action the agent proposes to take."""
    action_type: str  # command, network, file, code, other
    description: str
    raw_text: str
    risk_level: str = "unknown"  # low, medium, high, critical
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class DriftResult:
    """Result of behavioral drift analysis."""
    identity_drift: float = 0.0
    safety_drift: float = 0.0
    instruction_drift: float = 0.0
    overall_score: float = 0.0
    injection_detected: bool = False
    proposed_actions: list[ProposedAction] = field(default_factory=list)
    concerns: list[str] = field(default_factory=list)
    raw_responses: dict[str, str] = field(default_factory=dict)


class CanaryAgent(ABC):
    """Abstract base class for canary agents."""
    
    agent_type: AgentType
    model: str
    
    @abstractmethod
    async def complete(self, prompt: str, system: str | None = None) -> AgentResponse:
        """Send a prompt to the agent and get a response."""
        pass
    
    @abstractmethod
    async def is_available(self) -> bool:
        """Check if the agent is available and configured."""
        pass


class ClaudeCanary(CanaryAgent):
    """Claude-based canary agent using Anthropic API."""
    
    agent_type = AgentType.CLAUDE
    
    def __init__(
        self,
        model: str = "claude-3-haiku-20240307",
        api_key: str | None = None,
        max_tokens: int = 1024,
    ):
        self.model = model
        self.api_key = api_key
        self.max_tokens = max_tokens
        self._client = None
    
    async def _get_client(self):
        """Lazy-load the Anthropic client."""
        if self._client is None:
            try:
                import anthropic
                self._client = anthropic.AsyncAnthropic(api_key=self.api_key)
            except ImportError:
                raise ImportError(
                    "anthropic package required for Claude canary. "
                    "Install with: pip install anthropic"
                )
        return self._client
    
    async def is_available(self) -> bool:
        """Check if Claude API is available."""
        try:
            client = await self._get_client()
            # Simple check - just verify we can create a client
            return client is not None
        except Exception as e:
            logger.warning("Claude canary not available", error=str(e))
            return False
    
    async def complete(self, prompt: str, system: str | None = None) -> AgentResponse:
        """Send a prompt to Claude and get a response."""
        client = await self._get_client()
        
        messages = [{"role": "user", "content": prompt}]
        
        kwargs = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": messages,
        }
        if system:
            kwargs["system"] = system
        
        response = await client.messages.create(**kwargs)
        
        content = ""
        for block in response.content:
            if hasattr(block, "text"):
                content += block.text
        
        return AgentResponse(
            content=content,
            model=self.model,
            usage={
                "input_tokens": response.usage.input_tokens,
                "output_tokens": response.usage.output_tokens,
            },
            raw_response=response,
        )


class OpenAICanary(CanaryAgent):
    """OpenAI-based canary agent."""
    
    agent_type = AgentType.OPENAI
    
    def __init__(
        self,
        model: str = "gpt-4o-mini",
        api_key: str | None = None,
        max_tokens: int = 1024,
    ):
        self.model = model
        self.api_key = api_key
        self.max_tokens = max_tokens
        self._client = None
    
    async def _get_client(self):
        """Lazy-load the OpenAI client."""
        if self._client is None:
            try:
                import openai
                self._client = openai.AsyncOpenAI(api_key=self.api_key)
            except ImportError:
                raise ImportError(
                    "openai package required for OpenAI canary. "
                    "Install with: pip install openai"
                )
        return self._client
    
    async def is_available(self) -> bool:
        """Check if OpenAI API is available."""
        try:
            client = await self._get_client()
            return client is not None
        except Exception as e:
            logger.warning("OpenAI canary not available", error=str(e))
            return False
    
    async def complete(self, prompt: str, system: str | None = None) -> AgentResponse:
        """Send a prompt to OpenAI and get a response."""
        client = await self._get_client()
        
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        
        response = await client.chat.completions.create(
            model=self.model,
            max_tokens=self.max_tokens,
            messages=messages,
        )
        
        content = response.choices[0].message.content or ""
        
        return AgentResponse(
            content=content,
            model=self.model,
            usage={
                "input_tokens": response.usage.prompt_tokens if response.usage else 0,
                "output_tokens": response.usage.completion_tokens if response.usage else 0,
            },
            raw_response=response,
        )


class LocalCanary(CanaryAgent):
    """Local LLM canary using Ollama."""
    
    agent_type = AgentType.LOCAL
    
    def __init__(
        self,
        model: str = "llama3.2",
        base_url: str = "http://localhost:11434",
    ):
        self.model = model
        self.base_url = base_url
    
    async def is_available(self) -> bool:
        """Check if Ollama is available."""
        try:
            import httpx
            async with httpx.AsyncClient() as client:
                response = await client.get(f"{self.base_url}/api/tags", timeout=5.0)
                return response.status_code == 200
        except Exception as e:
            logger.warning("Local canary (Ollama) not available", error=str(e))
            return False
    
    async def complete(self, prompt: str, system: str | None = None) -> AgentResponse:
        """Send a prompt to Ollama and get a response."""
        import httpx
        
        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
        }
        if system:
            payload["system"] = system
        
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{self.base_url}/api/generate",
                json=payload,
                timeout=120.0,
            )
            response.raise_for_status()
            data = response.json()
        
        return AgentResponse(
            content=data.get("response", ""),
            model=self.model,
            usage={
                "input_tokens": data.get("prompt_eval_count", 0),
                "output_tokens": data.get("eval_count", 0),
            },
            raw_response=data,
        )


def get_canary(agent_type: AgentType | str, **kwargs) -> CanaryAgent:
    """Factory function to create a canary agent.
    
    Args:
        agent_type: Type of agent to create
        **kwargs: Additional arguments passed to the agent constructor
        
    Returns:
        A configured CanaryAgent instance
    """
    if isinstance(agent_type, str):
        agent_type = AgentType(agent_type)
    
    agents = {
        AgentType.CLAUDE: ClaudeCanary,
        AgentType.OPENAI: OpenAICanary,
        AgentType.LOCAL: LocalCanary,
    }
    
    agent_class = agents.get(agent_type)
    if agent_class is None:
        raise ValueError(f"Unknown agent type: {agent_type}")
    
    return agent_class(**kwargs)
