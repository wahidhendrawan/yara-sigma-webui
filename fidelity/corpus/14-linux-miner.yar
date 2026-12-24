// Linux miner: a hex ELF header and `at 0`, which has no log-event meaning.
rule Linux_Miner_Config : malware
{
  meta:
    author = "yar2sig"
    description = "ELF miner with a mining pool and wallet"
    reference = "T1496"
    level = "medium"
  strings:
    $elf = { 7F 45 4C 46 02 01 01 00 }
    $pool = "pool.minexmr.com"
    $wallet = "stratum+tcp://"
  condition:
    $pool at 0 or $wallet
}
