/*
 * PROJECT:     ReactOS MSV1_0
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Connection-oriented NTLMv2 with explicit identities
 * COPYRIGHT:   See project history for authorship
 *
 * References: Samuel Serapión's 2011 NTLMSSP protocol.c and calculations.c,
 * [MS-NLMP] sections 2.2.1, 2.2.2 and 3.3.2. The HMAC implementation is
 * Kai Blin's Wine helper, linked unchanged from secur32.
 */

#include "../precomp.h"
#include "exchange.h"
#include "../../secur32/wine/hmac_md5.h"

#define NEGOTIATE_SIGN          0x00000010
#define NEGOTIATE_SEAL          0x00000020
#define TARGET_TYPE_SERVER      0x00020000
#define NEGOTIATE_TARGET_INFO   0x00800000
#define NEGOTIATE_VERSION       0x02000000
#define NEGOTIATE_KEY_EXCH      0x40000000
/* Unicode, NTLM, extended session security and 128-bit protection. */
#define SECURITY_FLAGS          0x20080201
#define REQUIRED_FLAGS          (SECURITY_FLAGS | NEGOTIATE_VERSION)
#define OPTIONAL_FLAGS          (NEGOTIATE_SIGN | NEGOTIATE_SEAL | 0x80008004)
#define CHALLENGE_BASE          48
#define CHALLENGE_HEADER        56
#define AUTH_HEADER             88
#define MAX_TOKEN               1904
#define AV_COMPUTER             1
#define AV_DOMAIN               2
#define AV_FLAGS                6
#define AV_TIMESTAMP            7
#define AV_MIC                  2

/* SSPI buffers may be unaligned. All wire integers are little-endian. */
static USHORT
Read16(const BYTE *Data)
{
    USHORT Value;
    RtlCopyMemory(&Value, Data, sizeof(Value));
    return Value;
}

static ULONG
Read32(const BYTE *Data)
{
    ULONG Value;
    RtlCopyMemory(&Value, Data, sizeof(Value));
    return Value;
}

static VOID
Write16(BYTE *Data, USHORT Value)
{
    RtlCopyMemory(Data, &Value, sizeof(Value));
}

static VOID
Write32(BYTE *Data, ULONG Value)
{
    RtlCopyMemory(Data, &Value, sizeof(Value));
}

static BOOLEAN
CheckMessage(PSecBuffer In, ULONG Type, ULONG Header, ULONG Maximum)
{
    return In && In->pvBuffer && In->cbBuffer >= Header && In->cbBuffer <= Maximum &&
           RtlEqualMemory(In->pvBuffer, "NTLMSSP", 8) &&
           Read32((const BYTE *)In->pvBuffer + 8) == Type;
}

static BOOLEAN
CheckField(const BYTE *Field, ULONG Header, ULONG Size)
{
    USHORT Length = Read16(Field);
    ULONG Offset = Read32(Field + 4);

    /* MaxLength is advisory on the wire. Validate Length against the real token. */
    return !Length || (Offset >= Header && Offset <= Size && Length <= Size - Offset);
}

static VOID
SetField(BYTE *Field, ULONG Offset, USHORT Length)
{
    Write16(Field, Length);
    Write16(Field + 2, Length);
    Write32(Field + 4, Offset);
}

static VOID
SetVersion(BYTE *Version)
{
    RTL_OSVERSIONINFOW Info = { sizeof(Info) };

    RtlGetVersion(&Info);
    Version[0] = (BYTE)Info.dwMajorVersion;
    Version[1] = (BYTE)Info.dwMinorVersion;
    Write16(Version + 2, (USHORT)Info.dwBuildNumber);
    Version[7] = 15;
}

static BOOLEAN
EqualDigest(const BYTE *Left, const BYTE *Right)
{
    volatile ULONG Difference = 0;
    ULONG Index;

    for (Index = 0; Index < 16; ++Index)
        Difference |= Left[Index] ^ Right[Index];
    return Difference == 0;
}

static VOID
SetResponseKey(PNTLM_IDENTITY Id, const BYTE *Verifier)
{
    HMAC_MD5_CTX Hmac;
    ULONG Index;

    /* NTOWFv2 uppercases the user name only. */
    HMACMD5Init(&Hmac, Verifier, 16);
    for (Index = 0; Index < Id->UserLength / sizeof(WCHAR); ++Index)
    {
        WCHAR Upper = RtlUpcaseUnicodeChar(Id->User[Index]);
        HMACMD5Update(&Hmac, (const BYTE *)&Upper, sizeof(Upper));
    }
    HMACMD5Update(&Hmac, (const BYTE *)Id->Domain, Id->DomainLength);
    HMACMD5Final(&Hmac, Id->ResponseKey);
    RtlSecureZeroMemory(&Hmac, sizeof(Hmac));
}

NTSTATUS
NtlmSetIdentity(PNTLM_IDENTITY Id, const SEC_WINNT_AUTH_IDENTITY_W *Input)
{
    UNICODE_STRING Password;
    BYTE Hash[16];
    NTSTATUS Status;

    if (!Input || Input->Flags != SEC_WINNT_AUTH_IDENTITY_UNICODE ||
        !Input->User || !Input->UserLength || Input->UserLength >= ARRAYSIZE(Id->User) ||
        (Input->DomainLength && !Input->Domain) || Input->DomainLength >= ARRAYSIZE(Id->Domain) ||
        !Input->Password || !Input->PasswordLength || Input->PasswordLength > 0x7fff)
        return SEC_E_NO_CREDENTIALS;

    Password.Buffer = (PWSTR)Input->Password;
    Password.MaximumLength = Password.Length = (USHORT)(Input->PasswordLength * sizeof(WCHAR));
    Status = SystemFunction007(&Password, Hash);
    if (NT_SUCCESS(Status))
    {
        Id->UserLength = (USHORT)(Input->UserLength * sizeof(WCHAR));
        Id->DomainLength = (USHORT)(Input->DomainLength * sizeof(WCHAR));
        RtlCopyMemory(Id->User, Input->User, Id->UserLength);
        Id->User[Input->UserLength] = UNICODE_NULL;
        if (Id->DomainLength)
            RtlCopyMemory(Id->Domain, Input->Domain, Id->DomainLength);
        Id->Domain[Input->DomainLength] = UNICODE_NULL;
        SetResponseKey(Id, Hash);
    }
    RtlSecureZeroMemory(Hash, sizeof(Hash));
    return Status;
}

static BYTE *
PutPair(BYTE *Cursor, USHORT Type, const VOID *Data, USHORT Length)
{
    Write16(Cursor, Type);
    Write16(Cursor + 2, Length);
    RtlCopyMemory(Cursor + 4, Data, Length);
    return Cursor + 4 + Length;
}

NTSTATUS
NtlmChallenge(PNTLM_EXCHANGE State, PSecBuffer In, PSecBuffer Out, ULONG RequiredFlags)
{
    WCHAR Name[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD Count = ARRAYSIZE(Name);
    USHORT NameSize;
    FILETIME Time;
    const BYTE *Request;
    BYTE *Reply = State->Challenge, *Info, *End;
    ULONG Flags, Size;

    if (!CheckMessage(In, 1, 40, sizeof(State->Negotiate)))
        return SEC_E_INVALID_TOKEN;
    Request = In->pvBuffer;
    if (!CheckField(Request + 16, 40, In->cbBuffer) || !CheckField(Request + 24, 40, In->cbBuffer))
        return SEC_E_INVALID_TOKEN;
    Flags = Read32(Request + 12);
    if ((Flags & REQUIRED_FLAGS) != REQUIRED_FLAGS || (Flags & RequiredFlags) != RequiredFlags ||
        ((Flags & NEGOTIATE_SEAL) && !(Flags & NEGOTIATE_SIGN)))
        return SEC_E_UNSUPPORTED_FUNCTION;
    Flags &= REQUIRED_FLAGS | OPTIONAL_FLAGS;
    Flags |= TARGET_TYPE_SERVER | NEGOTIATE_TARGET_INFO;

    if (!GetComputerNameW(Name, &Count) || !Count || Count >= ARRAYSIZE(Name))
        return SEC_E_INTERNAL_ERROR;
    NameSize = (USHORT)(Count * sizeof(WCHAR));
    /* Target name, two NetBIOS AV pairs, timestamp and an AV terminator. */
    Size = CHALLENGE_HEADER + 3 * NameSize + 24;
    if (Size > sizeof(State->Challenge))
        return SEC_E_INTERNAL_ERROR;
    if (!Out || !Out->pvBuffer || Out->cbBuffer < Size)
        return SEC_E_BUFFER_TOO_SMALL;

    RtlZeroMemory(Reply, Size);
    RtlCopyMemory(Reply, "NTLMSSP", 8);
    Write32(Reply + 8, 2);
    SetField(Reply + 12, CHALLENGE_HEADER, NameSize);
    Write32(Reply + 20, Flags);
    if (!RtlGenRandom(Reply + 24, 8))
        return SEC_E_INTERNAL_ERROR;
    SetVersion(Reply + 48);
    RtlCopyMemory(Reply + CHALLENGE_HEADER, Name, NameSize);
    Info = Reply + CHALLENGE_HEADER + NameSize;
    End = PutPair(Info, AV_COMPUTER, Name, NameSize);
    End = PutPair(End, AV_DOMAIN, Name, NameSize);
    GetSystemTimeAsFileTime(&Time);
    End = PutPair(End, AV_TIMESTAMP, &Time, sizeof(Time));
    SetField(Reply + 40, (ULONG)(Info - Reply), (USHORT)(End - Info + 4));
    State->Flags = Flags;
    State->NegotiateLength = In->cbBuffer;
    RtlCopyMemory(State->Negotiate, Request, In->cbBuffer);
    State->ChallengeLength = Size;
    RtlCopyMemory(Out->pvBuffer, Reply, Size);
    Out->cbBuffer = Size;
    return STATUS_SUCCESS;
}

/* Older servers can omit the timestamp. Validate it when present. */
static NTSTATUS
CheckTargetInfo(const BYTE *Info, ULONG Size, const BYTE **Time, ULONG *FlagsOffset)
{
    BOOLEAN Computer = FALSE, Domain = FALSE;
    ULONG Offset = 0;

    *Time = NULL;
    *FlagsOffset = 0;
    while (Size - Offset >= 4)
    {
        USHORT Type = Read16(Info + Offset);
        USHORT Length = Read16(Info + Offset + 2);
        Offset += 4;
        if (Length > Size - Offset)
            return SEC_E_INVALID_TOKEN;
        switch (Type)
        {
            case 0:
                if (Length || Offset != Size || !Computer || !Domain)
                    return SEC_E_INVALID_TOKEN;
                return STATUS_SUCCESS;

            case AV_COMPUTER:
            case AV_DOMAIN:
                if (!Length || (Length & 1) ||
                    (Type == AV_COMPUTER ? Computer : Domain))
                    return SEC_E_INVALID_TOKEN;
                if (Type == AV_COMPUTER)
                    Computer = TRUE;
                else
                    Domain = TRUE;
                break;

            case AV_TIMESTAMP:
                if (*Time || Length != sizeof(FILETIME))
                    return SEC_E_INVALID_TOKEN;
                *Time = Info + Offset;
                break;

            case AV_FLAGS:
                if (*FlagsOffset || Length != sizeof(ULONG))
                    return SEC_E_INVALID_TOKEN;
                if (Read32(Info + Offset) & ~AV_MIC)
                    return SEC_E_UNSUPPORTED_FUNCTION;
                *FlagsOffset = Offset;
                break;

            default:
                /* Only additional DNS names are meaningful without target bindings. */
                if (Type < 3 || Type > 5 || (Length & 1))
                    return SEC_E_UNSUPPORTED_FUNCTION;
                break;
        }
        Offset += Length;
    }
    return SEC_E_INVALID_TOKEN;
}

static VOID
ComputeResponse(const NTLM_IDENTITY *Id, const BYTE *Challenge, const BYTE *Blob,
                ULONG Size, BYTE *Proof, BYTE *Key)
{
    HMAC_MD5_CTX Hmac;

    HMACMD5Init(&Hmac, Id->ResponseKey, sizeof(Id->ResponseKey));
    HMACMD5Update(&Hmac, Challenge, MSV1_0_CHALLENGE_LENGTH);
    HMACMD5Update(&Hmac, Blob, Size);
    HMACMD5Final(&Hmac, Proof);
    HMACMD5Init(&Hmac, Id->ResponseKey, sizeof(Id->ResponseKey));
    HMACMD5Update(&Hmac, Proof, 16);
    HMACMD5Final(&Hmac, Key);
    RtlSecureZeroMemory(&Hmac, sizeof(Hmac));
}

static VOID
ComputeMic(const NTLM_EXCHANGE *State, const BYTE *Key, const BYTE *Auth,
           ULONG Size, BYTE *Mic)
{
    static const BYTE Zero[16] = {0};
    HMAC_MD5_CTX Hmac;

    HMACMD5Init(&Hmac, Key, 16);
    HMACMD5Update(&Hmac, State->Negotiate, State->NegotiateLength);
    HMACMD5Update(&Hmac, State->Challenge, State->ChallengeLength);
    HMACMD5Update(&Hmac, Auth, AUTH_HEADER - sizeof(Zero));
    HMACMD5Update(&Hmac, Zero, sizeof(Zero));
    HMACMD5Update(&Hmac, Auth + AUTH_HEADER, Size - AUTH_HEADER);
    HMACMD5Final(&Hmac, Mic);
    RtlSecureZeroMemory(&Hmac, sizeof(Hmac));
}

/* CheckTargetInfo has already validated the AV lengths. Only a computer
 * name can match a requested service host. This is not mutual authentication. */
static BOOLEAN
MatchTarget(PCUNICODE_STRING Target, const BYTE *Info, ULONG Size)
{
    UNICODE_STRING Host = *Target, Name;
    WCHAR Buffer[512];
    ULONG Offset = 0, i;

    for (i = 0; i < Target->Length / sizeof(WCHAR); ++i)
    {
        if (!Target->Buffer[i])
            return FALSE;
        if (Target->Buffer[i] == L'/')
        {
            if (i == 0 || Host.Buffer != Target->Buffer)
                return FALSE;
            Host.Buffer += i + 1;
            Host.Length -= (i + 1) * sizeof(WCHAR);
        }
    }
    if (!Host.Length)
        return FALSE;
    while (Size - Offset >= 4)
    {
        USHORT Type = Read16(Info + Offset);
        USHORT Length = Read16(Info + Offset + 2);
        Offset += 4;
        if (Length > Size - Offset)
            return FALSE;
        if ((Type == AV_COMPUTER || Type == 3) && Length == Host.Length && Length <= sizeof(Buffer))
        {
            RtlCopyMemory(Buffer, Info + Offset, Length);
            Name.Buffer = Buffer;
            Name.Length = Name.MaximumLength = Length;
            if (RtlEqualUnicodeString(&Host, &Name, TRUE))
                return TRUE;
        }
        Offset += Length;
    }
    return FALSE;
}

NTSTATUS
NtlmAuthenticate(PNTLM_EXCHANGE State, const NTLM_IDENTITY *Id, PSecBuffer In, PSecBuffer Out,
                 PCUNICODE_STRING Target)
{
    const BYTE *Challenge, *Info, *Time;
    BYTE Nonce[8], *Auth, *Nt, *Blob, *Pairs;
    ULONG Flags, FlagsOffset, Offset, Size, Header;
    USHORT InfoLength, NtLength, LmLength, WorkstationLength;
    WCHAR Workstation[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD Count = ARRAYSIZE(Workstation);
    FILETIME Timestamp;
    NTSTATUS Status;

    if (!Id || !Id->UserLength)
        return SEC_E_NO_CREDENTIALS;
    if (!State->NegotiateLength || State->NegotiateLength > sizeof(State->Negotiate) ||
        !CheckMessage(In, 2, CHALLENGE_BASE, sizeof(State->Challenge)))
        return SEC_E_INVALID_TOKEN;
    Challenge = In->pvBuffer;
    Flags = Read32(Challenge + 20);
    if ((Flags & SECURITY_FLAGS) != SECURITY_FLAGS || !(Flags & NEGOTIATE_TARGET_INFO) ||
        (Flags & NEGOTIATE_KEY_EXCH) ||
        ((Flags ^ State->Flags) & (NEGOTIATE_SIGN | NEGOTIATE_SEAL)))
        return SEC_E_UNSUPPORTED_FUNCTION;
    /* Older peers put the payload at byte 48 when VERSION is absent. */
    Header = (Flags & NEGOTIATE_VERSION) ? CHALLENGE_HEADER : CHALLENGE_BASE;
    if (!CheckField(Challenge + 12, Header, In->cbBuffer) ||
        !CheckField(Challenge + 40, Header, In->cbBuffer))
        return SEC_E_INVALID_TOKEN;
    InfoLength = Read16(Challenge + 40);
    if (!InfoLength)
        return SEC_E_INVALID_TOKEN;
    Info = Challenge + Read32(Challenge + 44);
    Status = CheckTargetInfo(Info, InfoLength, &Time, &FlagsOffset);
    if (Status != STATUS_SUCCESS)
        return Status;

    if (Target && !MatchTarget(Target, Info, InfoLength))
        return SEC_E_WRONG_PRINCIPAL;

    /* [MS-NLMP] 3.1.5.1.2 uses client time if the server omitted MsvAvTimestamp.
     * Keep the transcript MIC and never send an LM proof. */
    LmLength = Time ? 24 : 0;
    if (Time)
        RtlCopyMemory(&Timestamp, Time, sizeof(Timestamp));
    else
        GetSystemTimeAsFileTime(&Timestamp);

    /* 16-byte proof, 28-byte client header, AV pairs and four reserved bytes. */
    NtLength = (USHORT)(48 + InfoLength + (FlagsOffset ? 0 : 8));
    /* [MS-NLMP] 2.2.1.3. The workstation is part of the authenticated
     * transcript, including for an account qualified by the client machine. */
    if (!GetComputerNameW(Workstation, &Count) || !Count || Count >= ARRAYSIZE(Workstation))
        return SEC_E_INTERNAL_ERROR;
    WorkstationLength = (USHORT)(Count * sizeof(WCHAR));
    Size = AUTH_HEADER + Id->DomainLength + Id->UserLength +
           WorkstationLength + LmLength + NtLength;
    if (!Out || !Out->pvBuffer || Size > MAX_TOKEN || Out->cbBuffer < Size)
        return SEC_E_BUFFER_TOO_SMALL;
    if (!RtlGenRandom(Nonce, sizeof(Nonce)))
        return SEC_E_INTERNAL_ERROR;

    /* Input and output may refer to the same application buffer. */
    RtlCopyMemory(State->Challenge, Challenge, In->cbBuffer);
    State->ChallengeLength = In->cbBuffer;
    Info = State->Challenge + (Info - Challenge);
    Auth = Out->pvBuffer;
    RtlZeroMemory(Auth, Size);
    RtlCopyMemory(Auth, "NTLMSSP", 8);
    Write32(Auth + 8, 3);
    Write32(Auth + 60, Flags);
    if (Flags & NEGOTIATE_VERSION)
        SetVersion(Auth + 64);
    Offset = AUTH_HEADER;
    SetField(Auth + 28, Offset, Id->DomainLength);
    RtlCopyMemory(Auth + Offset, Id->Domain, Id->DomainLength);
    Offset += Id->DomainLength;
    SetField(Auth + 36, Offset, Id->UserLength);
    RtlCopyMemory(Auth + Offset, Id->User, Id->UserLength);
    Offset += Id->UserLength;
    SetField(Auth + 44, Offset, WorkstationLength);
    RtlCopyMemory(Auth + Offset, Workstation, WorkstationLength);
    Offset += WorkstationLength;
    /* A timestamped challenge requires a zero LM response. */
    SetField(Auth + 12, Offset, LmLength);
    Offset += LmLength;
    SetField(Auth + 20, Offset, NtLength);
    SetField(Auth + 52, Size, 0);

    Nt = Auth + Offset;
    Blob = Nt + 16;
    Blob[0] = Blob[1] = 1;
    RtlCopyMemory(Blob + 8, &Timestamp, sizeof(Timestamp));
    RtlCopyMemory(Blob + 16, Nonce, sizeof(Nonce));
    Pairs = Blob + 28;
    RtlCopyMemory(Pairs, Info, InfoLength);
    if (!FlagsOffset)
    {
        /* Replace the old terminator and leave the zeroed terminator after the flags. */
        FlagsOffset = InfoLength;
        Write16(Pairs + FlagsOffset - 4, AV_FLAGS);
        Write16(Pairs + FlagsOffset - 2, sizeof(ULONG));
    }
    Write32(Pairs + FlagsOffset, AV_MIC);
    ComputeResponse(Id, State->Challenge + 24, Blob, NtLength - 16, Nt, State->Key);
    ComputeMic(State, State->Key, Auth, Size, Auth + 72);
    State->Flags = Flags;
    Out->cbBuffer = Size;
    return STATUS_SUCCESS;
}

/* Wine's local authentication path (Kai Blin and Hans Leidekker for CodeWeavers)
 * also uses an empty identity and a transcript MIC. Only a one-use, matched
 * local context can reach this path. No account secret is needed or returned. */
NTSTATUS
NtlmLocalAuthenticate(PNTLM_EXCHANGE Client, PNTLM_EXCHANGE Server, PSecBuffer Out)
{
    BYTE *Auth = Out->pvBuffer;
    ULONG Offset;

    if (!Auth || Out->cbBuffer < AUTH_HEADER)
        return SEC_E_BUFFER_TOO_SMALL;
    if (!RtlGenRandom(Server->Key, sizeof(Server->Key)))
        return SEC_E_INTERNAL_ERROR;
    Client->Flags = Server->Flags;
    RtlCopyMemory(Client->Key, Server->Key, sizeof(Client->Key));
    RtlZeroMemory(Auth, AUTH_HEADER);
    RtlCopyMemory(Auth, "NTLMSSP", 8);
    Write32(Auth + 8, 3);
    for (Offset = 12; Offset <= 52; Offset += 8)
        SetField(Auth + Offset, AUTH_HEADER, 0);
    Write32(Auth + 60, Server->Flags);
    SetVersion(Auth + 64);
    ComputeMic(Server, Server->Key, Auth, AUTH_HEADER, Auth + 72);
    Out->cbBuffer = AUTH_HEADER;
    return STATUS_SUCCESS;
}

NTSTATUS
NtlmLocalAccept(PNTLM_EXCHANGE Server, PSecBuffer In)
{
    const BYTE *Auth = In->pvBuffer;
    BYTE Mic[16];
    ULONG Offset;
    BOOLEAN Match;

    if (!CheckMessage(In, 3, AUTH_HEADER, AUTH_HEADER) || Read32(Auth + 60) != Server->Flags)
        return SEC_E_INVALID_TOKEN;
    for (Offset = 12; Offset <= 52; Offset += 8)
        if (Read16(Auth + Offset) || Read32(Auth + Offset + 4) != AUTH_HEADER)
            return SEC_E_INVALID_TOKEN;
    ComputeMic(Server, Server->Key, Auth, AUTH_HEADER, Mic);
    Match = EqualDigest(Mic, Auth + 72);
    RtlSecureZeroMemory(Mic, sizeof(Mic));
    return Match ? STATUS_SUCCESS : SEC_E_LOGON_DENIED;
}

/* Runs in MSV1_0 inside LSA after SAM lookup. Only the network logon profile
 * leaves this boundary. Never return an account verifier to the requester. */
NTSTATUS
NtlmValidateNetwork(PLSA_SAM_PWD_DATA Data, PSAMPR_USER_INFO_BUFFER Account)
{
    PMSV1_0_LM20_LOGON Logon = Data->LogonInfo;
    const BYTE *Response = (const BYTE *)Logon->CaseSensitiveChallengeResponse.Buffer;
    ULONG Size = Logon->CaseSensitiveChallengeResponse.Length;
    NTLM_IDENTITY Identity = {0};
    BYTE Proof[16], Key[16];
    const BYTE *Time;
    ULONG FlagsOffset;
    NTSTATUS Status;

    if (!Account->All.NtPasswordPresent || !Account->All.NtOwfPassword.Buffer ||
        Account->All.NtOwfPassword.Length != sizeof(ENCRYPTED_NT_OWF_PASSWORD) ||
        !Response || Size < 52 || Size > MAX_TOKEN || Response[16] != 1 || Response[17] != 1 ||
        !Logon->UserName.Length || Logon->UserName.Length >= sizeof(Identity.User) ||
        Logon->LogonDomainName.Length >= sizeof(Identity.Domain) ||
        !RtlEqualUnicodeString(&Logon->UserName, (PCUNICODE_STRING)&Account->All.UserName, TRUE))
        return STATUS_LOGON_FAILURE;
    Status = CheckTargetInfo(Response + 44, Size - 48, &Time, &FlagsOffset);
    if (Status != STATUS_SUCCESS || !Time || !RtlEqualMemory(Response + 24, Time, sizeof(FILETIME)))
        return STATUS_LOGON_FAILURE;

    Identity.UserLength = Logon->UserName.Length;
    Identity.DomainLength = Logon->LogonDomainName.Length;
    RtlCopyMemory(Identity.User, Logon->UserName.Buffer, Identity.UserLength);
    if (Identity.DomainLength)
        RtlCopyMemory(Identity.Domain, Logon->LogonDomainName.Buffer, Identity.DomainLength);
    SetResponseKey(&Identity, (const BYTE *)Account->All.NtOwfPassword.Buffer);
    ComputeResponse(&Identity, Logon->ChallengeToClient, Response + 16, Size - 16, Proof, Key);
    Status = STATUS_WRONG_PASSWORD;
    if (EqualDigest(Proof, Response))
    {
        Data->LogonType = NetLogonNtKey;
        RtlCopyMemory(&Data->UserSessionKey, Key, sizeof(Key));
        Status = STATUS_SUCCESS;
    }
    RtlSecureZeroMemory(&Identity, sizeof(Identity));
    RtlSecureZeroMemory(Proof, sizeof(Proof));
    RtlSecureZeroMemory(Key, sizeof(Key));
    return Status;
}

/* Use the normal LSA network logon path, including account restrictions.
 * The caller still verifies the MIC before publishing an SSPI context. */
static NTSTATUS
ValidateWithLsa(const NTLM_EXCHANGE *State, const BYTE *Auth, BYTE *Key, PHANDLE PeerToken)
{
    struct
    {
        MSV1_0_LM20_LOGON Logon;
        WCHAR User[257], Domain[256];
        WCHAR Workstation[MAX_COMPUTERNAME_LENGTH + 1];
        BYTE Response[MAX_TOKEN];
    } Request = {0};
    PMSV1_0_LM20_LOGON Logon = &Request.Logon;
    PMSV1_0_LM20_LOGON_PROFILE Profile = NULL;
    ULONG Size = 0;
    HANDLE Token = NULL;
    NTSTATUS Status, SubStatus;

    if (!Read16(Auth + 36) || (Read16(Auth + 36) & 1) || (Read16(Auth + 28) & 1) ||
        Read16(Auth + 36) >= sizeof(Request.User) || Read16(Auth + 28) >= sizeof(Request.Domain) ||
        Read16(Auth + 44) >= sizeof(Request.Workstation))
        return SEC_E_INVALID_TOKEN;
    if (!LsaFunctions || !LsaFunctions->CallPackageEx)
        return SEC_E_NO_AUTHENTICATING_AUTHORITY;
    Logon->MessageType = MsV1_0NetworkLogon;
    Logon->ParameterControl = MSV1_0_RETURN_PROFILE_PATH;
    Logon->UserName.Buffer = Request.User;
    Logon->UserName.Length = Logon->UserName.MaximumLength = Read16(Auth + 36);
    RtlCopyMemory(Request.User, Auth + Read32(Auth + 40), Logon->UserName.Length);
    Logon->LogonDomainName.Buffer = Request.Domain;
    Logon->LogonDomainName.Length = Logon->LogonDomainName.MaximumLength = Read16(Auth + 28);
    if (Logon->LogonDomainName.Length)
        RtlCopyMemory(Request.Domain, Auth + Read32(Auth + 32), Logon->LogonDomainName.Length);
    Logon->Workstation.Buffer = Request.Workstation;
    Logon->Workstation.Length = Logon->Workstation.MaximumLength = Read16(Auth + 44);
    if (Logon->Workstation.Length)
        RtlCopyMemory(Request.Workstation, Auth + Read32(Auth + 48), Logon->Workstation.Length);
    RtlCopyMemory(Logon->ChallengeToClient, State->Challenge + 24, MSV1_0_CHALLENGE_LENGTH);
    Logon->CaseSensitiveChallengeResponse.Buffer = (PCHAR)Request.Response;
    Logon->CaseSensitiveChallengeResponse.Length = Read16(Auth + 20);
    Logon->CaseSensitiveChallengeResponse.MaximumLength = Read16(Auth + 20);
    RtlCopyMemory(Request.Response, Auth + Read32(Auth + 24), Read16(Auth + 20));
    Status = LsaFunctions->CallPackageEx(NULL, &Request, &Token, sizeof(Request),
                                         (PVOID *)&Profile, &Size, &SubStatus);
    RtlSecureZeroMemory(&Request, sizeof(Request));
    if (NT_SUCCESS(Status) && Token && Profile && Size >= sizeof(*Profile) &&
        Profile->MessageType == MsV1_0Lm20LogonProfile)
    {
        RtlCopyMemory(Key, Profile->UserSessionKey, MSV1_0_USER_SESSION_KEY_LENGTH);
        *PeerToken = Token;
        Token = NULL;
        Status = STATUS_SUCCESS;
    }
    else
        Status = SEC_E_LOGON_DENIED;
    if (Token)
        CloseHandle(Token);
    if (Profile)
    {
        RtlSecureZeroMemory(Profile, Size);
        LsaFreeReturnBuffer(Profile);
    }
    return Status;
}

NTSTATUS
NtlmAccept(PNTLM_EXCHANGE State, const NTLM_IDENTITY *Id, PSecBuffer In, PHANDLE PeerToken)
{
    HANDLE Token = NULL;
    const BYTE *Auth, *Response, *Blob, *Info, *Time;
    ULONG Offset, Size, FlagsOffset;
    BYTE Proof[16], Key[16], Mic[16];
    USHORT Length;
    NTSTATUS Status;

    if (Id && !Id->UserLength)
        return SEC_E_NO_CREDENTIALS;
    if (!State->NegotiateLength || State->NegotiateLength > sizeof(State->Negotiate) ||
        State->ChallengeLength < CHALLENGE_HEADER ||
        State->ChallengeLength > sizeof(State->Challenge) ||
        !CheckMessage(In, 3, AUTH_HEADER, MAX_TOKEN))
        return SEC_E_INVALID_TOKEN;

    Auth = In->pvBuffer;
    for (Offset = 12; Offset <= 52; Offset += 8)
    {
        if (!CheckField(Auth + Offset, AUTH_HEADER, In->cbBuffer))
            return SEC_E_INVALID_TOKEN;
    }
    if (Read32(Auth + 60) != State->Flags || Read16(Auth + 52) ||
        Read16(Auth + 12) != 24 || (Read16(Auth + 44) & 1))
        return SEC_E_INVALID_TOKEN;
    if (Id && (Read16(Auth + 36) != Id->UserLength || Read16(Auth + 28) != Id->DomainLength ||
        !RtlEqualMemory(Auth + Read32(Auth + 40), Id->User, Id->UserLength) ||
        (Id->DomainLength &&
         !RtlEqualMemory(Auth + Read32(Auth + 32), Id->Domain, Id->DomainLength))))
        return SEC_E_LOGON_DENIED;

    Length = Read16(Auth + 20);
    if (Length < 48)
        return SEC_E_INVALID_TOKEN;
    Response = Auth + Read32(Auth + 24);
    Blob = Response + 16;
    if (Blob[0] != 1 || Blob[1] != 1)
        return SEC_E_INVALID_TOKEN;
    Size = Length - 48;
    Info = Blob + 28;
    Status = CheckTargetInfo(Info, Size, &Time, &FlagsOffset);
    if (Status != STATUS_SUCCESS)
        return Status;
    if (!Time)
        return SEC_E_INVALID_TOKEN;

    /* Match the issued target attributes and timestamp before accepting the MIC. */
    if (!FlagsOffset || Read32(Info + FlagsOffset) != AV_MIC ||
        !RtlEqualMemory(Time, Blob + 8, sizeof(FILETIME)) ||
        Size != Read16(State->Challenge + 40) + 8u ||
        !RtlEqualMemory(Info, State->Challenge + Read32(State->Challenge + 44), Size - 12))
        return SEC_E_LOGON_DENIED;

    if (Id)
    {
        ComputeResponse(Id, State->Challenge + 24, Blob, Length - 16, Proof, Key);
        if (!EqualDigest(Proof, Response))
        {
            RtlSecureZeroMemory(Proof, sizeof(Proof));
            RtlSecureZeroMemory(Key, sizeof(Key));
            return SEC_E_LOGON_DENIED;
        }
    }
    else
    {
        Status = ValidateWithLsa(State, Auth, Key, &Token);
        if (!NT_SUCCESS(Status))
            return Status;
    }
    ComputeMic(State, Key, Auth, In->cbBuffer, Mic);
    Status = SEC_E_LOGON_DENIED;
    if (EqualDigest(Mic, Auth + 72))
    {
        RtlCopyMemory(State->Key, Key, sizeof(Key));
        *PeerToken = Token;
        Token = NULL;
        Status = STATUS_SUCCESS;
    }
    if (Token)
        NtClose(Token);
    RtlSecureZeroMemory(Key, sizeof(Key));
    RtlSecureZeroMemory(Proof, sizeof(Proof));
    RtlSecureZeroMemory(Mic, sizeof(Mic));
    return Status;
}
