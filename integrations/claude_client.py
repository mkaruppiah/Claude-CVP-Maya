import os
from dotenv import load_dotenv
from anthropic import Anthropic

load_dotenv()

def ask_claude(question: str) -> str:
    api_key = os.getenv("ANTHROPIC_API_KEY")

    if not api_key:
        return "Claude API key is not configured. Local Ollama remains available."

    client = Anthropic()

    response = client.messages.create(
        model=os.getenv("CLAUDE_MODEL", "claude-sonnet-4-5"),
        max_tokens=1024,
        messages=[
            {"role": "user", "content": question}
        ]
    )

    return "\n".join(
        block.text for block in response.content
        if block.type == "text"
    )

if __name__ == "__main__":
    print(ask_claude("Explain enterprise cloud security architecture."))
