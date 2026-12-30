1 stdcall SpInitialize(long ptr ptr)
2 stdcall SpLsaModeInitialize(long ptr ptr ptr)
3 stdcall SpUserModeInitialize(long ptr ptr ptr)
4 stdcall LsaApCallPackage(ptr ptr ptr long ptr ptr ptr)
5 stdcall LsaApCallPackagePassthrough(ptr ptr ptr long ptr ptr ptr)
6 stdcall LsaApCallPackageUntrusted(ptr ptr ptr long ptr ptr ptr)
7 stdcall LsaApInitializePackage(long ptr ptr ptr ptr)
8 stdcall LsaApLogonTerminated(ptr)
9 stdcall LsaApLogonUserEx2(ptr long ptr ptr long ptr ptr ptr ptr ptr ptr ptr ptr ptr ptr ptr)
10 stub Msv1_0ExportSubAuthenticationRoutine
11 stub Msv1_0SubAuthenticationPresent
12 stub MsvGetLogonAttemptCount
13 stub MsvSamLogoff
14 stub MsvSamValidate
15 stub MsvValidateTarget
32 stdcall SpInstanceInit(long ptr ptr)
