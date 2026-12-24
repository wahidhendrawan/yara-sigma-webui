// Browser extension token theft: regex flags `/i` and `/s` map to `|re|i`
// and `|re|s`.
rule Browser_Extension_Token_Theft : malware
{
  meta:
    author = "yar2sig"
    description = "Extension reads stored sessions and sends them out"
    reference = "T1539 T1041"
    level = "high"
  strings:
    $session = /chrome\.storage\.local\.get\(/i
    $cookie = /document\.cookie\s*=\s*[^;]+;/s
    $send = "fetch("
  condition:
    any of them
}
