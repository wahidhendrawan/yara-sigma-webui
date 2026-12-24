// Office macro loader: `base64` maps to Sigma's `base64offset`; `nocase`
// matches Sigma's default case-insensitive strings.
rule Office_Macro_Loader : malware
{
  meta:
    author = "yar2sig"
    description = "Macro that decodes a base64 PowerShell command"
    reference = "T1059.005 T1140"
    level = "high"
  strings:
    $vba = "AutoOpen" nocase
    $blob = "powershell" base64
    $url = "http://"
  condition:
    all of them
}
