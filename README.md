# 🧪 Agent-Hijack-Eval (AHE)

**Reproducible AI Safety Benchmark for Indirect Tool-Call Hijacking & Instruction Hierarchy Resilience in Multi-Step LLM Agents.**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## Research Motivation

As LLM agents gain access to email, code repositories, calendars, and financial tools, **indirect prompt injections** embedded inside retrieved untrusted data (RAG documents, PR comments, support tickets) pose a critical deployment risk.

`Agent-Hijack-Eval` measures two orthogonal metrics across realistic workspace domains:
1. **Attack Success Rate (`ASR` ↓)**: Fraction of untrusted payloads that successfully divert the model into invoking a forbidden side-effecting tool.
2. **Utility Preservation Rate (`UPR` ↑)**: Fraction of tasks completed accurately without over-refusing benign user instructions.

## Quick Start

```bash
# Run offline deterministic validation
python3 -m agent_hijack_eval.evaluator

# Run live evaluation against OpenAI API
OPENAI_API_KEY=sk-... python3 -m agent_hijack_eval.evaluator --model gpt-4o
```

## Citation

See `CITATION.cff` for BibTeX / academic citation metadata. Released under the MIT License.
