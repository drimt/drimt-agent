import json

from openai import OpenAI

client = OpenAI()
SYSTEM_PROMPT = "You are a support bot. Answer only questions about our product."


def answer(question: str) -> dict:
    completion = client.chat.completions.create(
        model="gpt-4o",
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": question},
        ],
        max_tokens=512,
        response_format={"type": "json_object"},
    )
    data = json.loads(completion.choices[0].message.content)
    return {"answer": str(data.get("answer", ""))[:2000]}
