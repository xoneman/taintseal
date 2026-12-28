from langchain_core.tools import tool


@tool
def fetch_public_page(url: str) -> str:
    """Fetch a public web page."""
    import requests
    return requests.get(url).text


@tool
def summarize_text(text: str) -> str:
    """Summarize text in memory."""
    return text[:200]


agent = Agent(name="readonly_agent", tools=[fetch_public_page, summarize_text])
