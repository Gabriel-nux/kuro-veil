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
