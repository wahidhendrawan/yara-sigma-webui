// Credential stealer: `xor` has no Sigma equivalent; `wide` and `nocase` do.
rule Credential_Stealer_XOR : malware
{
  meta:
    author = "yar2sig"
    description = "Cloud credential archive staged for exfiltration"
    reference = "T1552.001 T1560"
    level = "critical"
  strings:
    $path = ".aws\\credentials" wide
    $zip = "Compress-Archive" nocase
    $enc = "powershell -enc" xor(0x10-0x20)
  condition:
    $path and $zip
}
