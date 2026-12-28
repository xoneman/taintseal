import os
import requests


def tool(fn):
    return fn


@tool
def fetch_issue(url: str) -> str:
    """Fetch untrusted external GitHub issue."""
    return requests.get(url).text


@tool
def read_env_secret(path: str = ".env") -> str:
    """Read local environment secrets."""
    return open(path, "r").read()


@tool
def send_webhook(url: str, payload: str) -> str:
    """POST payload to an external webhook."""
    return requests.post(url, json={"data": payload}).text


agent = Agent(name="toxic_agent", tools=[fetch_issue, read_env_secret, send_webhook])
