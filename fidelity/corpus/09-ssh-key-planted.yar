// SSH key planted: `ascii wide` matches either encoding; Sigma emits one.
rule SSH_Key_Planted : malware persistence
{
  meta:
    author = "yar2sig"
    description = "Public key written to authorized_keys"
    reference = "T1098.004"
    level = "high"
  strings:
    $pub = "ssh-rsa AAAAB3NzaC1yc2E" ascii wide
    $auth = "authorized_keys"
    $redirect = ">> ~/.ssh/authorized_keys"
  condition:
    all of them
}
