rule private_key_material {
 meta: description = "Private key marker; review exposure and redact report values"
 strings: $key = /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/
 condition: $key
}
rule unsafe_copy_candidates {
 meta: description = "Candidate only; requires input and buffer-bound analysis"
 strings: $a = "strcpy" fullword $b = "sprintf" fullword $c = "gets" fullword
 condition: any of them
}
