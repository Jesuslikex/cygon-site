# Independent check for delayed GitHub Actions schedules.
$ErrorActionPreference = 'Stop'
$repo = 'Jesuslikex/cygon-site'
$cli = (Get-Command gh.exe).Source
function Invoke-GitHub {
    $result = & $cli @args
    if ($LASTEXITCODE -ne 0) { throw "GitHub request failed ($LASTEXITCODE)" }
    $result
}
$encoded = Invoke-GitHub api "repos/$repo/contents/hacks.json?ref=hacks-feed" --jq .content
$snapshot = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(($encoded -join ''))) | ConvertFrom-Json
$age = ([DateTimeOffset]::UtcNow - [DateTimeOffset]::Parse($snapshot.checked)).TotalMinutes
$title = 'Crypto hacks feed overdue'
$issues = Invoke-GitHub issue list --repo $repo --state open --search "$title in:title" --json 'number,title' | ConvertFrom-Json
$issue = $issues | Where-Object title -EQ $title | Select-Object -First 1
if ($age -gt 45) {
    if (!$issue) {
        Invoke-GitHub issue create --repo $repo --title $title --body "Last successful incident check was $($snapshot.checked). The feed watchdog requested a fresh check."
    }
    Invoke-GitHub workflow run hacks-feed.yml --repo $repo --ref main
} elseif ($issue) {
    Invoke-GitHub issue close $issue.number --repo $repo --comment "Feed recovered at $($snapshot.checked)."
}
Write-Output ("Last success {0}, age {1:N0} minutes." -f $snapshot.checked, $age)
