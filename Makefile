.PHONY: setup test eval demo serve demo-live demo-llm demo-mcp token
PY=.venv/bin/python

setup:
	uv sync -p 3.11

test:
	$(PY) -m pytest -q

eval:
	$(PY) -m evals.run

demo:
	$(PY) -m agents.scripted_demo

serve:
	ISOLATION=process $(PY) -m uvicorn gateway.app:app --port 8100

demo-live:
	BASE=http://127.0.0.1:8100 $(PY) -m agents.scripted_demo

demo-llm:
	$(PY) -m agents.claude_agent

demo-mcp:
	$(PY) -m agents.mcp_client_demo

token:
	@$(PY) -m agents.mint_token $(ARGS)
