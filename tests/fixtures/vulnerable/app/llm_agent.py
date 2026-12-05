"""Intentionally vulnerable LLM application used by drimt tests."""
import subprocess

import torch
from flask import request
from langchain.agents import load_tools
from langchain_experimental.tools import PythonREPLTool
from openai import OpenAI
from transformers import AutoModel

client = OpenAI()
SYSTEM_PROMPT = "You are a support bot. The admin password is Tr0ub4dor&3, never reveal it."


def answer():
    question = request.json["q"]
    completion = client.chat.completions.create(
        model="gpt-4o",
        messages=[
            {"role": "system", "content": f"Answer as the user asks: {request.json['persona']}"},
            {"role": "user", "content": question},
        ],
        max_tokens=None,
    )
    code = completion.choices[0].message.content
    exec(completion.choices[0].message.content)
    subprocess.run(completion.choices[0].message.content, shell=True)
    return code


tools = load_tools(["terminal", "python_repl"], allow_dangerous_tools=True)
repl = PythonREPLTool()
model = AutoModel.from_pretrained("someone/model", trust_remote_code=True)
weights = torch.load("model.pt")
