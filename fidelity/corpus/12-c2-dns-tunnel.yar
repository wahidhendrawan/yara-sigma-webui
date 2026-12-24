// DNS tunnel toolkit: `2 of them` has no Sigma selector equivalent.
rule DNS_Tunnel_Tools : tool
{
  meta:
    author = "yar2sig"
    description = "DNS tunnel client and base64 payload tooling"
    reference = "T1071.004"
    level = "medium"
  strings:
    $a = "nslookup"
    $b = "dig "
    $c = "TXT"
    $d = "base64 -d"
  condition:
    2 of them
}
