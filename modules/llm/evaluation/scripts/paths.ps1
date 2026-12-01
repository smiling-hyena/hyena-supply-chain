$EvaluationRoot = Split-Path -Parent $PSScriptRoot
$LlmModuleRoot = Split-Path -Parent $EvaluationRoot
$ModulesRoot = Split-Path -Parent $LlmModuleRoot
$RepositoryRoot = Split-Path -Parent $ModulesRoot
$DataRoot = if ($env:HYENA_LLM_DATA_DIR) {
    [IO.Path]::GetFullPath($env:HYENA_LLM_DATA_DIR)
} else {
    Join-Path $RepositoryRoot 'data\llm'
}
$ProjectPython = Join-Path $RepositoryRoot '.venv\Scripts\python.exe'
$LlamaServerPath = if ($env:HYENA_LLM_SERVER_PATH) {
    [IO.Path]::GetFullPath($env:HYENA_LLM_SERVER_PATH)
} else {
    Join-Path $DataRoot 'runtime\llama.cpp\llama-server.exe'
}
$ModelPath = if ($env:HYENA_LLM_MODEL_PATH) {
    [IO.Path]::GetFullPath($env:HYENA_LLM_MODEL_PATH)
} else {
    Join-Path $DataRoot 'models\cybersec-assistant-3b-Q8_0.gguf'
}
$ApiKeyPath = if ($env:HYENA_LLM_API_KEY_FILE) {
    [IO.Path]::GetFullPath($env:HYENA_LLM_API_KEY_FILE)
} else {
    Join-Path $DataRoot 'runtime\llama-api-key.txt'
}
