import ollama

from backend.llm.incident_prompt_builder import (
    build_incident_prompt
)


def analyze_incident(
    incident,
    mitre_info
):

    prompt = build_incident_prompt(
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