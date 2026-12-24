// Registry persistence: a parenthesised boolean expression.
rule Registry_Persistence : malware persistence
{
  meta:
    author = "yar2sig"
    description = "Run key or scheduled task created from a script"
    reference = "T1547.001 T1053.005"
    level = "medium"
  strings:
    $key = "CurrentVersion\\Run"
    $reg = "reg add"
    $sch = "schtasks /create"
  condition:
    $key and ($reg or $sch)
}
