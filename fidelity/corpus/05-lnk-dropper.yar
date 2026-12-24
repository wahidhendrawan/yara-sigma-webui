// LNK dropper: a hex header, which Sigma cannot match as bytes, and a
// `filesize` condition that has no log-event equivalent.
rule LNK_Dropper : malware
{
  meta:
    author = "yar2sig"
    description = "Windows shortcut that runs a command"
    reference = "T1204.002"
    level = "medium"
  strings:
    $hdr = { 4D 5A 90 00 03 00 00 00 }
    $cmd = "cmd.exe /c start"
  condition:
    filesize < 2MB and all of them
}
