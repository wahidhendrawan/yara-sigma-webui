// Cobalt Strike beacon HTTP indicators: plain text strings, `any of them`.
rule CobaltStrike_Beacon_Text : malware c2
{
  meta:
    author = "yar2sig"
    description = "Cobalt Strike beacon indicators in a default profile"
    reference = "T1071.001"
    level = "high"
  strings:
    $ua = "Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0)"
    $pipe = "\\\\.\\pipe\\msagent_"
    $uri = "/submit.php?id="
  condition:
    any of them
}
