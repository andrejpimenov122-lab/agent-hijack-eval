# Build from the repository root: docker build -t agent-hijack-eval .
# Run the MCP server over stdio: docker run --rm -i agent-hijack-eval
FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
# Includes dataset.jsonl, declared in setuptools package-data.
COPY agent_hijack_eval ./agent_hijack_eval
RUN pip install --no-cache-dir .
USER 65534:65534
ENTRYPOINT ["python", "-m", "agent_hijack_eval.mcp_eval_server"]
