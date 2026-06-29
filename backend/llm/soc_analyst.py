import ollama

from backend.llm.prompt_builder import (
    build_prompt
)


def analyze_incident(
    incident,
    mitre_info
):

    prompt = build_prompt(
        incident,
        mitre_info
    )

    response = ollama.chat(
        model="qwen3:8b",
        messages=[
            {
                "role": "user",
                "content": prompt
            }
        ]
    )

    return response["message"]["content"]