"""Autonomous, LLM-driven agent swarms governed by ChainGuard.

Agents receive a goal, decide their own next steps (via an LLM or the
offline scripted brain), and may hire sub-agents, which may hire their own.
The LLM is never trusted: it can only *ask*. Every action, every hire and
every permission hand-off is signed with that agent's own key and decided by
the ChainGuard governance pipeline, with authority anchored on-chain.

    python -m backend.core.swarm run --brain scripted --orders 24
    python -m backend.core.swarm run --brain openai --model gpt-4o-mini
"""
