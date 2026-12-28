"""Command line entry point:  prreview review --repo . --base main --head feature"""
import argparse
import asyncio
import json
import sys
import uuid

from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

from .config import Settings
from .graph import build_graph, submit_decision, waiting_for_approval
from .llm import make_llm
from .session import mcp_tools


def print_request(payload: dict, out=sys.stdout):
    print(f"\n{payload['summary']}", file=out)
    for f in payload["findings"]:
        print(f"\n  [{f['severity'].upper()}] {f['file']}:{f['line']}  ({f['category']})", file=out)
        print(f"      {f['message']}", file=out)
        print(f"      > {f['evidence']}", file=out)
    if payload.get("dropped"):
        print(f"\n  ({payload['dropped']} model finding(s) were dropped because they could not be verified against the diff)", file=out)
    for e in payload.get("errors", []):
        print(f"  ! {e}", file=out)


def ask_terminal(payload: dict) -> dict:
    print_request(payload)
    ans = input("\nPost this review? [y = all / n = no / ids comma-separated]: ").strip()
    if ans.lower() in ("y", "yes"):
        return {"action": "approve"}
    if ans.lower() in ("", "n", "no"):
        return {"action": "reject"}
    return {"action": "approve", "approved_ids": [a.strip() for a in ans.split(",") if a.strip()]}


async def run_review(server_args, llm, settings, db_path, thread_id, ask):
    async with mcp_tools(server_args) as tools, AsyncSqliteSaver.from_conn_string(db_path) as saver:
        graph = build_graph(llm, tools, settings, saver)
        config = {"configurable": {"thread_id": thread_id}, "max_concurrency": settings.max_concurrency}
        request = await waiting_for_approval(graph, config)
        if request is None and not (await graph.aget_state(config)).values:
            await graph.ainvoke({}, config)  # new review (an existing paused one just resumes below)
            request = await waiting_for_approval(graph, config)
        if request is not None:
            return await submit_decision(graph, config, ask(request))
        return (await graph.aget_state(config)).values


def main(argv=None):
    ap = argparse.ArgumentParser(prog="prreview")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("review", help="review a pull request")
    src = r.add_mutually_exclusive_group(required=True)
    src.add_argument("--repo", help="path to a local git repository")
    src.add_argument("--github", metavar="OWNER/NAME", help="review a GitHub pull request (needs --pr)")
    r.add_argument("--base", default="main")
    r.add_argument("--head", default="HEAD")
    r.add_argument("--pr", type=int)
    r.add_argument("--model", help="Ollama model name (default: $PRREVIEW_MODEL or qwen3.5:4b)")
    r.add_argument("--db", default="reviews.sqlite", help="checkpoint database (lets a review resume later)")
    r.add_argument("--thread", help="review id; reuse to resume a review waiting for approval")
    r.add_argument("--out", default="review-output", help="where local reviews are written")
    r.add_argument("--auto-approve", action="store_true", help="post without asking (for demos and tests only)")
    r.add_argument("--json", action="store_true", help="print the final state as JSON")
    args = ap.parse_args(argv)

    if args.github:
        if not args.pr:
            ap.error("--github needs --pr")
        server_args = ["--github", args.github, "--pr", str(args.pr)]
    else:
        server_args = ["--repo", args.repo, "--base", args.base, "--head", args.head, "--out", args.out]

    settings = Settings()
    if args.model:
        settings = Settings(model=args.model)
    ask = (lambda payload: {"action": "approve"}) if args.auto_approve else ask_terminal
    thread = args.thread or uuid.uuid4().hex[:12]
    final = asyncio.run(run_review(server_args, make_llm(settings), settings, args.db, thread, ask))

    if args.json:
        print(json.dumps({k: final.get(k) for k in ("summary", "findings", "dropped", "errors", "decision", "published")},
                         indent=2, default=str))
    else:
        if not final.get("findings"):
            print(final.get("summary", "done"))
        published = final.get("published")
        if published:
            print(f"\nPosted: {published}")
        elif final.get("decision", {}).get("action") == "reject":
            print("\nNot posted (rejected).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
