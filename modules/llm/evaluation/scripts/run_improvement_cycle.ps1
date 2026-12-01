[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-z0-9][a-z0-9._-]{2,40}$')]
    [string]$ExperimentId,

    [Parameter(Mandatory = $true)]
    [string]$Prompt,

    [Parameter(Mandatory = $true)]
    [string]$Hypothesis,

    [ValidateSet('v2', 'v3-evidence-id')]
    [string]$SchemaMode = 'v2',

    [string[]]$Policy,

    [ValidateSet('default', 'semantic-tagged', 'semantic-candidates')]
    [string]$InputVariant = 'default',

    [switch]$ApplySemanticRules,

    [switch]$Execute
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'paths.ps1')
$python = $ProjectPython
$server = $LlamaServerPath
$modelFile = $ModelPath
$apiKeyFile = $ApiKeyPath
$configPath = Join-Path $EvaluationRoot 'config\improvement_cycle.json'
$runEval = Join-Path $PSScriptRoot 'run_eval.py'
$validator = Join-Path $PSScriptRoot 'validate_and_compare_results.py'
$scorer = Join-Path $PSScriptRoot 'score_improvement_cycle.py'
$semanticAdjudicator = Join-Path $PSScriptRoot 'apply_verified_semantic_rules.py'
$pilotInputs = Join-Path $DataRoot 'datasets\prepared\pilot-mixed-8-v2-inputs.jsonl'
$pilotInputsV3 = Join-Path $DataRoot 'datasets\prepared\pilot-mixed-8-v3-evidence-compact-inputs.jsonl'
$pilotInputsSemantic = Join-Path $DataRoot 'datasets\prepared\pilot-mixed-8-v4-semantic-tagged-inputs.jsonl'
$pilotInputsCandidates = Join-Path $DataRoot 'datasets\prepared\pilot-mixed-8-v5-semantic-candidates-inputs.jsonl'
$pilotTruth = Join-Path $DataRoot 'datasets\prepared\pilot-mixed-8-v2-ground-truth.jsonl'
$baseline = Join-Path $DataRoot 'results\pilot-cybersec-assistant-3b-v1.jsonl'
$promptRoot = (Resolve-Path -LiteralPath (Join-Path $EvaluationRoot 'prompts')).Path
$promptPath = (Resolve-Path -LiteralPath $Prompt).Path
if ([IO.Path]::GetFullPath($promptPath).StartsWith($promptRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -eq $false) {
    throw "Prompt must be inside $promptRoot."
}
$policyPaths = @()
if ($Policy) {
    foreach ($policyItem in $Policy) {
        $resolvedPolicy = (Resolve-Path -LiteralPath $policyItem).Path
        if ([IO.Path]::GetFullPath($resolvedPolicy).StartsWith($promptRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -eq $false) {
            throw "Policy must be inside $promptRoot."
        }
        $policyPaths += $resolvedPolicy
    }
}
$selectedPilotInputs = if ($InputVariant -eq 'semantic-candidates') { $pilotInputsCandidates } elseif ($InputVariant -eq 'semantic-tagged') { $pilotInputsSemantic } elseif ($SchemaMode -eq 'v3-evidence-id') { $pilotInputsV3 } else { $pilotInputs }
$required = @($python, $server, $modelFile, $apiKeyFile, $configPath, $runEval, $validator, $scorer, $selectedPilotInputs, $pilotTruth, $baseline, $promptPath)
if ($policyPaths.Count) { $required += $policyPaths }
if ($ApplySemanticRules) { $required += $semanticAdjudicator }
foreach ($path in $required) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Required file is missing: $path" }
}
$template = Get-Content -LiteralPath $promptPath -Raw
if (($template.Split('{{PACKAGE_EVIDENCE}}').Count - 1) -ne 1) { throw 'Prompt must contain exactly one evidence placeholder.' }
$runDirectory = Join-Path $DataRoot ("results\cycles\" + $ExperimentId)
$resultPath = Join-Path $runDirectory 'results.jsonl'
$rawResultPath = if ($ApplySemanticRules) { Join-Path $runDirectory 'raw-results.jsonl' } else { $resultPath }
$validationJson = Join-Path $runDirectory 'validation.json'
$comparisonMarkdown = Join-Path $runDirectory 'comparison.md'
$comparisonCsv = Join-Path $runDirectory 'comparison.csv'
$gateJson = Join-Path $runDirectory 'gate-decision.json'
$gateMarkdown = Join-Path $runDirectory 'gate-decision.md'
$stdoutLog = Join-Path $runDirectory 'llama-server.stdout.log'
$stderrLog = Join-Path $runDirectory 'llama-server.stderr.log'

$plan = [pscustomobject]@{
    ExperimentId = $ExperimentId
    Prompt = $promptPath
    Hypothesis = $Hypothesis
    PilotSamples = 8
    SchemaMode = $SchemaMode
    Policy = $policyPaths
    InputVariant = $InputVariant
    ApplySemanticRules = [bool]$ApplySemanticRules
    ResultDirectory = $runDirectory
    StaticOnly = $true
    PackageCodeExecution = $false
    DryRun = -not $Execute
}
if (-not $Execute) {
    $plan | ConvertTo-Json
    return
}
if (Test-Path -LiteralPath $runDirectory) { throw "Refusing to overwrite experiment directory: $runDirectory" }
New-Item -ItemType Directory -Path $runDirectory | Out-Null
$serverProcess = $null
$startedServer = $false
try {
    $listener = @(Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue)
    if ($listener.Count -eq 0) {
        $serverHelp = (& $server --help 2>&1 | Out-String)
        if ($serverHelp -notmatch "(?m)(?:^|\s)-cram(?:\s|,|$)") {
            throw 'This llama.cpp build does not advertise -cram; refusing an unbounded prompt cache.'
        }
        if ($serverHelp -notmatch "(?m)--reasoning\s+\[on\|off\|auto\]") {
            throw 'This llama.cpp build does not advertise --reasoning off.'
        }
        $arguments = @(
            '--model', $modelFile, '--chat-template', 'chatml', '--host', '127.0.0.1', '--port', '8080',
            '--ctx-size', '16384', '--temp', '0', '--seed', '42', '--parallel', '1', '-cram', '2048',
            '--reasoning', 'off', '--n-gpu-layers', '99',
            '--api-key-file', $apiKeyFile, '--cors-origins', 'localhost', '--no-webui'
        )
        $serverProcess = Start-Process -FilePath $server -ArgumentList $arguments -WindowStyle Hidden -PassThru -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog
        $startedServer = $true
    } elseif ($listener.Count -ne 1 -or $listener[0].LocalAddress -ne '127.0.0.1') {
        throw 'Port 8080 is not a single loopback-only listener.'
    }
    $key = (Get-Content -LiteralPath $apiKeyFile -Raw).Trim()
    $headers = @{ Authorization = "Bearer $key" }
    $healthy = $false
    for ($attempt = 0; $attempt -lt 90; $attempt++) {
        try {
            $health = Invoke-RestMethod -Uri 'http://127.0.0.1:8080/health' -Headers $headers -TimeoutSec 2
            if ($health.status -eq 'ok') { $healthy = $true; break }
        } catch {}
        Start-Sleep -Milliseconds 500
    }
    if (-not $healthy) { throw 'llama-server did not become healthy.' }
    $evaluationArguments = @('--input', $selectedPilotInputs, '--output', $rawResultPath, '--prompt', $promptPath, '--model', 'cybersec-assistant-3b-q8_0', '--temperature', '0', '--seed', '42', '--max-tokens', '1600', '--timeout', '180', '--schema-mode', $SchemaMode)
    foreach ($policyPath in $policyPaths) { $evaluationArguments += @('--policy', $policyPath) }
    & $python $runEval @evaluationArguments
    if ($LASTEXITCODE -ne 0) { throw 'run_eval.py failed.' }
    if ($ApplySemanticRules) {
        & $python $semanticAdjudicator --inputs $selectedPilotInputs --results $rawResultPath --output $resultPath
        if ($LASTEXITCODE -ne 0) { throw 'apply_verified_semantic_rules.py failed.' }
    }
    $validatorArguments = @('--inputs', $selectedPilotInputs, '--ground-truth', $pilotTruth, '--results', $resultPath, '--output-json', $validationJson, '--output-markdown', $comparisonMarkdown, '--output-csv', $comparisonCsv)
    if ($SchemaMode -eq 'v2') { $validatorArguments += @('--baseline-results', $baseline) }
    & $python $validator @validatorArguments
    if ($LASTEXITCODE -ne 0) { throw 'validate_and_compare_results.py failed.' }
    & $python $scorer --validation $validationJson --config $configPath --experiment-id $ExperimentId --hypothesis $Hypothesis --output-json $gateJson --output-markdown $gateMarkdown
    if ($LASTEXITCODE -ne 0) { throw 'score_improvement_cycle.py failed.' }
    $plan | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $runDirectory 'experiment.json') -Encoding utf8
} finally {
    if ($startedServer -and $null -ne $serverProcess) {
        $process = Get-Process -Id $serverProcess.Id -ErrorAction SilentlyContinue
        if ($process -and $process.Path -eq $server) { Stop-Process -Id $process.Id -ErrorAction SilentlyContinue }
    }
}
