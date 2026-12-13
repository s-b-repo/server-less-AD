# Windows two-code sign-in lab

The credential provider adds a Windows sign-in option for `PRIVATEAD\totpconsole` on APP01. It submits two fresh eight-digit codes to the lab broker. The broker validates the enrolled device over hybrid TLS, checks the account and group membership over LDAPS, and signs a two-minute certificate for the enrolled TPM public key. Windows uses its smart-card Kerberos authentication package to sign the user in. The Windows account uses the smart-card-required setting. Other accounts retain their Windows sign-in options.

The prototype is scoped to APP01 and the temporary test certificate authority for `ad.example.test`. It needs the broker and domain controller at sign-in. The device needs pre-sign-in network access and a provisioned TPM virtual smart card. The Windows built-in Kerberos and SMB protocols keep their own cryptography. The provider-to-broker link uses X25519 plus ML-KEM-768 with ML-DSA-65 peer identities and AES-256-GCM.

## Build

Use the x64 MinGW toolchain and an OpenSSL 4.1 UCRT SDK with ML-DSA-65 and X25519MLKEM768 enabled. Build the credential provider with `build.sh`, passing the path to the cross-compiler, the OpenSSL SDK root, and the destination DLL. The SDK must contain `include/openssl` and `lib/libssl.a` and `lib/libcrypto.a`.

## Broker

Launch the signed Python release with `serve-console --node NODE --policy SIGNED_POLICY --issuer ISSUER_DIR`. This mode accepts the existing `activate` request and the Windows-specific `windows-logon` request for the enrolled `totpconsole` device. The signed `windows-console` ACL owns the `sign-in` action and pins the TPM certificate signing request. The issuer directory is private and contains the fixed `issuer.cnf` template, `tpm-csr.pem`, `issuer.pem`, `issuer-key.pem`, and OpenSSL CA state. The issuer config pin is part of the signed broker release. The live fixture's signed policy lasts 12 hours from staging. Renew it by signing a newer policy revision and installing its SHA-256 fingerprint on APP01 before restarting the broker.

The lab administrator enrolls two independent authenticator seeds, keeps the TPM card PIN under SYSTEM DPAPI, and installs the provider and its configuration in `C:\ProgramData\PrivateAD-TotpConsole`. The Windows provider and COM class share the ID `{9C51239E-9275-4E60-9094-0EFB2DE9A214}`. Recovery uses an existing Windows sign-in option and an administrator can unregister the lab class on APP01. To retire the fixture, disable `totpconsole`, remove its certificate mapping, withdraw the test issuer from NTAuth and the two lab machines’ local trust stores, and stop the broker.
