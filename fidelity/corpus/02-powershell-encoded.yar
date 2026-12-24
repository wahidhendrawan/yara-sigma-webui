// Encoded PowerShell runner: `wide`, `nocase`, a case-insensitive regex and
// a multi-field URL under `all of them`.
rule PowerShell_Encoded_Command : malware
{
  meta:
    author = "yar2sig"
    description = "PowerShell download and run with an encoded command"
    reference = "T1059.001 T1105"
    level = "high"
  strings:
    $cmd = "powershell.exe" wide
    $flag = "-enc" wide nocase
    $b64 = /[A-Za-z0-9+\/]{120,}={0,2}/i
    $url = "http://evil.example/payload.ps1"
  condition:
    all of them
}
