// Ransomware note: a YARA occurrence count (`#note`) has no Sigma equivalent.
rule Ransomware_Note_Count : ransomware
{
  meta:
    author = "yar2sig"
    description = "Ransom note repeated beside encrypted files"
    reference = "T1486"
    level = "high"
  strings:
    $note = "your files have been encrypted"
    $ext = ".locked" nocase
  condition:
    #note > 1 and all of them
}
