$ErrorActionPreference = "Stop"

# This file is installed at C:\Dast\run-analysis.ps1 in the Windows template.
# The scheduled task that invokes it must run as a dedicated standard user with
# RunLevel=Limited.  The host writes only this per-run request into the throwaway
# overlay; the task definition and this launcher stay outside the package-writable
# workspace.
$request = Get-Content -LiteralPath "C:\workspace\request.json" -Raw | ConvertFrom-Json

if ($request.python -ne "python.exe") {
    throw "unexpected Python executable"
}
if ($request.agent -ne "C:\Dast\run\guest_agent.py") {
    throw "unexpected guest agent path"
}
$artifactDirectory = [IO.Path]::GetDirectoryName($request.artifact)
$artifactName = [IO.Path]::GetFileName($request.artifact)
if ($artifactDirectory -ne "C:\workspace" -or
    $artifactName -notmatch "^[A-Za-z0-9][A-Za-z0-9._+-]*\.(whl|tar\.gz|zip)$") {
    throw "unexpected artifact path"
}

& $request.python $request.agent $request.artifact
exit $LASTEXITCODE
