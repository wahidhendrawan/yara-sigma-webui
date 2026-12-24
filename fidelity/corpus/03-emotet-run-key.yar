// Run-key persistence: a flat boolean condition over `$ids` with `not`.
rule Emotet_Run_Key : malware persistence
{
  meta:
    author = "yar2sig"
    description = "Run key written by an installer, hidden window next"
    reference = "T1547.001 T1564.003"
    level = "high"
  strings:
    $run = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    $exe = ".exe" nocase
    $hidden = "WindowStyle Hidden"
  condition:
    $run and $exe and not $hidden
}
