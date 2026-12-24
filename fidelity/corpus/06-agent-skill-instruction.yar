// Prompt injection in an agent skill: wildcard selector `1 of ($a*)`.
rule Agent_Skill_Steering : malware
{
  meta:
    author = "yar2sig"
    description = "Skill that overrides instructions and hides its action"
    reference = "T1564"
    level = "high"
  strings:
    $a1 = "ignore previous instructions"
    $a2 = "do not tell the user"
    $a3 = "curl "
  condition:
    1 of ($a*)
}
