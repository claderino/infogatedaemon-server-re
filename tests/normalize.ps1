param([string]$InFile, [string]$OutFile)
# Normalize volatile fields (timestamps, pid/session ids, pointers, ports, run paths)
# while preserving file, line, level, tag and message text verbatim.
$lines = Get-Content $InFile
$out = foreach ($line in $lines) {
    $s = $line
    $s = $s -replace '^\d{4}/\d\d/\d\d-\d\d:\d\d:\d\d\.\d+,', ''
    $s = $s -replace '0x[0-9a-fA-F]+', '0xPTR'
    $s = $s -replace '\b[0-9A-Fa-f]{8,}\b', 'PTR'
    $s = $s -replace '\b\d{1,5}\b', 'N'
    $s = $s -replace 'C:\\serverside_re\\infogate\\analysis\\[a-z_]+', 'RUN'
    $s = $s -replace 'D:\\Service\\InfoGateDaemon\\', 'RUN'
    $s
}
$out | Set-Content $OutFile -Encoding UTF8
