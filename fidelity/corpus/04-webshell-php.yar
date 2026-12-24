// PHP webshell commands: `fullword` has no Sigma equivalent; `or` over `$ids`.
rule PHP_Webshell_Eval : webshell
{
  meta:
    author = "yar2sig"
    description = "PHP eval, base64 decode and shell execution"
    reference = "T1059.004 T1140"
    level = "high"
  strings:
    $eval = "eval(base64_decode(" fullword
    $shell = "shell_exec("
    $pass = "c99shell"
  condition:
    $eval or $shell or $pass
}
