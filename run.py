#!/usr/bin/env python3
"""Запуск BudgetLite API + frontend."""
import argparse
import os
import uvicorn

def main():
    p = argparse.ArgumentParser(description="BudgetLite")
    p.add_argument("--host", default=os.getenv("HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(os.getenv("PORT", "8000")))
    args = p.parse_args()
    uvicorn.run("app:app", host=args.host, port=args.port, proxy_headers=False)

if __name__ == "__main__":
    main()
