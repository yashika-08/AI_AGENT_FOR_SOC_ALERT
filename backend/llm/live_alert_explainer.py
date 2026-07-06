import ollama


def explain_alert(alert):

    prompt = f"""
You are an experienced SOC analyst.

Analyze the following security alert.

Event ID:
{alert['event_id']}

Description:
{alert['description']}

MITRE:
{alert['mitre']}

Severity:
{alert['severity']}

Provide:

1. What happened    
2. Why it matters
3. Possible attacker objectives 
4. Recommended next steps

Keep the response concise and clear, suitable for a SOC analyst to quickly understand the alert and take action.
"""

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