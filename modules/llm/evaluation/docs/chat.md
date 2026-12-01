# Local static analysis chat

This tool reads prepared npm and PyPI evidence as text only and chats with the local model at `127.0.0.1`. It does not install, import, run, build, or compile a package, or connect to any URL found in one.

## Start

Run this in PowerShell.

```powershell
powershell -NoProfile -File modules/llm/evaluation/scripts/start_chat.ps1
```

If needed, the launcher starts the local model server hidden, waits for the model's `/health` to report ready, and then opens the chat. When you end the chat, the launcher also stops the server it started. If an already verified local server is running, it connects to that server and never stops it.

## Commands

```text
/sample list
/sample datadog_npm_001
/status
/reset
/unload
/help
/quit
```

After selecting a sample, ask in ordinary sentences. Examples:

```text
Explain the automatic execution trigger in the provided evidence, with the actual file path.
Separate direct evidence from inference.
Check whether the trigger -> source -> action -> sink flow holds.
```

## Safety and records

- The server address is allowed only as HTTP loopback.
- The API key is read from `data/llm/runtime/llama-api-key.txt`.
- The default chat policy is fixed in `modules/llm/evaluation/prompts/chat_system_v2.txt`. The old v1 is kept to reproduce past results.
- Per-sample evidence is read only for the single entry selected from `data/llm/datasets/prepared/chat-samples-v1`.
- The audit log is stored in `data/llm/results/chat`.
- The audit log records only the question, the answer, and the sample ID, and does not copy the package evidence text.
- Only the last four turns are kept in the model context, and the conversation is reset when the sample is changed.

## Limits

The model sometimes uses a short file name instead of the full file path, or generates evidence wording that does not exactly match the source text. Do not accept the model's citations as fact; check them against the prepared input.
