# Lines with a private word, as file:line. An entry "file: name" of $Imposed accepts a name that
# another program dictates: whole, in that case, and in that file. The rest of the line still counts.
function Find-PrivateWord([string[]]$Files, [string[]]$Words, [string[]]$Imposed = @()) {
    foreach ($file in $Files) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { continue }
        $names = @($Imposed | Where-Object { $_.StartsWith("${file}: ") } | ForEach-Object {
            '(?<![\w-])' + [regex]::Escape($_.Substring($file.Length + 2)) + '(?![\w-])'
        })
        $number = 0
        foreach ($line in [IO.File]::ReadAllLines((Resolve-Path -LiteralPath $file).ProviderPath)) {
            $number++
            foreach ($name in $names) { $line = $line -creplace $name, "`0" }
            foreach ($word in $Words) {
                if ($line.IndexOf($word, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    "${file}:$number"
                    break
                }
            }
        }
    }
}

# Text files that are not UTF-8 with LF, or that hold an emoji.
function Find-BadText([string[]]$Files) {
    $strict = [Text.UTF8Encoding]::new($false, $true)
    foreach ($file in $Files) {
        if ($file -match '\.(gif|ico|png)$' -or -not (Test-Path -LiteralPath $file -PathType Leaf)) { continue }
        $bytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $file).ProviderPath)
        try { $text = $strict.GetString($bytes) } catch { "${file}: not UTF-8"; continue }
        if ($text.Contains("`r")) { "${file}: CR" }
        if ($text -match '[\uD83C-\uD83E][\uDC00-\uDFFF]|\uFE0F') { "${file}: emoji" }
    }
}

# Commits by anyone but the author, or that credit someone else. Each one is "hash|author|committer|message".
function Find-ForeignCommit([string[]]$Commits, [string]$Author) {
    foreach ($commit in $Commits) {
        $hash, $by, $committer, $message = $commit -split '\|', 4
        if ($by -cne $Author -or $committer -cne $Author) { "${hash}: identity" }
        if ($message -match '(?m)^\s*[A-Za-z]+(-[A-Za-z]+)*-by:') { "${hash}: credit" }
    }
}
