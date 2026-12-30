/*
 * PROJECT:     ReactOS Applications
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Opt-in NT1 file client for isolated legacy servers
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 * CONTRIBUTOR: Samuel Serapion (2026)
 */

#include "smbclient.h"
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <smb2/smb2.h>
#include <smb2/libsmb2.h>
#include <smb2/libsmb2-raw.h>
#include <libsmb2-private.h>
#include "ntlmssp.h"
#include "md5.h"

/* One request in flight. Offsets start at the SMB header, excluding the TCP length. */
static BYTE Packet[65536];
static SOCKET Sock = INVALID_SOCKET;
static WORD Mid, Uid, Tid;
static DWORD Sequence, Length;
static BYTE *Key;
static BYTE KeySize;
static DWORD MaxBuffer;
static BOOL Signing;

static WORD
Get16(unsigned Offset)
{
    return Packet[Offset] | ((WORD)Packet[Offset + 1] << 8);
}

static DWORD
Get32(unsigned Offset)
{
    return Get16(Offset) | ((DWORD)Get16(Offset + 2) << 16);
}

static void
Put16(unsigned Offset, WORD Value)
{
    Packet[Offset] = (BYTE)Value;
    Packet[Offset + 1] = (BYTE)(Value >> 8);
}

static void
Put32(unsigned Offset, DWORD Value)
{
    Put16(Offset, (WORD)Value);
    Put16(Offset + 2, (WORD)(Value >> 16));
}

static BOOL
SocketIo(BYTE *Data, DWORD Size, BOOL Write)
{
    while (Size)
    {
        int N = Write ? send(Sock, (char *)Data, Size, 0) : recv(Sock, (char *)Data, Size, 0);
        if (N <= 0)
            return FALSE;
        Data += N;
        Size -= N;
    }
    return TRUE;
}

static void
Sign(DWORD Number)
{
    struct MD5Context Hash;
    BYTE Digest[16];

    Put32(14, Number);
    Put32(18, 0);
    MD5Init(&Hash);
    MD5Update(&Hash, Key, KeySize);
    MD5Update(&Hash, Packet, Length);
    MD5Final(Digest, &Hash);
    memcpy(Packet + 14, Digest, 8);
}

static void
Begin(BYTE Command, BYTE Words)
{
    Length = 35 + 2 * Words;
    memset(Packet, 0, Length);
    memcpy(Packet, "\xffSMB", 4);
    Packet[4] = Command;
    Packet[9] = 0x18;
    Put16(10, Signing ? 0xc805 : 0xc801);
    Put16(24, Tid);
    Put16(26, (WORD)GetCurrentProcessId());
    Put16(28, Uid);
    Put16(30, ++Mid);
    Packet[32] = Words;
}

static BOOL
Exchange(BYTE MinWords, DWORD Expected)
{
    DWORD Wire, Status, Data;
    BYTE Command = Packet[4], Signature[8];

    if (Length > sizeof(Packet) - 1 || (MaxBuffer && Length > MaxBuffer))
        return FALSE;
    Put16(33 + 2 * Packet[32], (WORD)(Length - 35 - 2 * Packet[32]));
    if (Key)
    {
        if (Sequence == 0)
            memcpy(Packet + 14, "BSRSPYL ", 8);
        else
            Sign(Sequence);
    }
    Wire = htonl(Length);
    if (!SocketIo((BYTE *)&Wire, 4, TRUE) || !SocketIo(Packet, Length, TRUE) ||
        !SocketIo((BYTE *)&Wire, 4, FALSE))
        return FALSE;
    Length = ntohl(Wire);
    if (Length < 35 || Length > sizeof(Packet) - 1 || !SocketIo(Packet, Length, FALSE) ||
        memcmp(Packet, "\xffSMB", 4) || Packet[4] != Command || !(Packet[9] & 0x80) ||
        Get16(30) != Mid)
        return FALSE;
    Data = 35 + 2 * Packet[32];
    if (Data > Length || Get16(Data - 2) != Length - Data)
        return FALSE;
    Status = Get32(5);
    if (Key && (Sequence || Status == 0))
    {
        memcpy(Signature, Packet + 14, 8);
        Sign(Sequence + 1);
        if (memcmp(Signature, Packet + 14, 8))
        {
            fputs("Server signature check failed.\n", stderr);
            return FALSE;
        }
        Sequence += 2;
    }
    if (Status != Expected)
    {
        fprintf(stderr, "SMB command %02x returned %08lx\n", Command, Status);
        return FALSE;
    }
    return Packet[32] >= MinWords;
}

static BOOL
Negotiate(char *Host)
{
    static const char Dialect[] = "\x02NT LM 0.12";
    struct sockaddr_in Address = {0};
    DWORD Timeout = 15000;
    char *Port = strchr(Host, ':');
    int Number = 445;

    if (Port)
    {
        *Port++ = 0;
        if (!*Port || strlen(Port) > 5 || strspn(Port, "0123456789") != strlen(Port))
            return FALSE;
        Number = atoi(Port);
    }
    Address.sin_family = AF_INET;
    Address.sin_addr.s_addr = inet_addr(Host);
    if (Address.sin_addr.s_addr == INADDR_NONE || !Number || Number > 65535)
        return FALSE;
    Address.sin_port = htons((WORD)Number);
    Sock = socket(AF_INET, SOCK_STREAM, 0);
    if (Sock == INVALID_SOCKET ||
        setsockopt(Sock, SOL_SOCKET, SO_RCVTIMEO, (char *)&Timeout, sizeof(Timeout)) ||
        setsockopt(Sock, SOL_SOCKET, SO_SNDTIMEO, (char *)&Timeout, sizeof(Timeout)) ||
        connect(Sock, (struct sockaddr *)&Address, sizeof(Address)))
        return FALSE;
    Begin(0x72, 0);
    memcpy(Packet + Length, Dialect, sizeof(Dialect));
    Length += sizeof(Dialect);
    if (!Exchange(17, 0) || Packet[32] != 17 || Get16(33) != 0)
        return FALSE;
    MaxBuffer = min(Get32(40), 65535);
    Signing = (Packet[35] & 4) != 0;
    printf("SMB1 NT LM 0.12  signing=%s  extended-security=%s\n",
           Signing ? "yes" : "no", Get32(52) & 0x80000000 ? "yes" : "no");
    return TRUE;
}

/* SMB1 extended security uses the same NTLMv2 provider as the modern client. */
static BOOL
Login(const char *Host, const char *User, const char *Domain)
{
    struct smb2_context *Context;
    struct auth_data *Auth = NULL;
    HCRYPTPROV Provider;
    char Password[PASSWORD_SIZE] = {0}, Nonce[8];
    BYTE *Blob, *Challenge = NULL;
    WORD Size, ChallengeSize = 0;
    BOOL Ok = FALSE;
    int Step;

    if (!Signing || (Get32(52) & 0x80000004) != 0x80000004 || MaxBuffer < 4096)
    {
        fputs("Signed extended security with Unicode is required.\n", stderr);
        return FALSE;
    }
    if (!CryptAcquireContextA(&Provider, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT))
        return FALSE;
    Ok = CryptGenRandom(Provider, sizeof(Nonce), (BYTE *)Nonce);
    CryptReleaseContext(Provider, 0);
    if (!Ok)
        return FALSE;
    Context = smb2_init_context();
    if (!Context)
        return FALSE;
    Ok = FALSE;
    /* The NTLM provider builds its cifs/ service name from the connection target. */
    Context->server = _strdup(Host);
    if (!Context->server)
        goto Done;
    if (!ReadPassword(Password) || !strncmp(Password, "ntlm:", 5))
        goto Done;
    smb2_set_user(Context, User);
    smb2_set_domain(Context, Domain);
    smb2_set_password(Context, Password);
    Auth = ntlmssp_init_context(User, Password, Domain, "ROUTER", Nonce);
    SecureZeroMemory(Password, sizeof(Password));
    if (!Auth)
        goto Done;
    ntlmssp_set_spnego_wrapping(Auth, 1);
    for (Step = 0; Step < 2; Step++)
    {
        if (ntlmssp_generate_blob(NULL, Context, time(NULL), Auth, Challenge, ChallengeSize,
                                  &Blob, &Size) || !Size || Size > MaxBuffer - 72)
            goto Done;
        if (Step && ntlmssp_get_session_key(Auth, &Key, &KeySize))
            goto Done;
        Begin(0x73, 12);
        Packet[33] = 0xff;
        Put16(37, 65535);
        Put16(39, 1);
        Put16(41, 1);
        Put16(47, Size);
        Put32(53, 0x8000005c);
        memcpy(Packet + Length, Blob, Size);
        Length += Size;
        if (Length & 1)
            Packet[Length++] = 0;
        Put32(Length, 0); /* Empty NativeOS and NativeLanMan */
        Length += 4;
        if (!Exchange(4, Step ? 0 : 0xc0000016) || Packet[32] != 4)
            goto Done;
        Uid = Get16(28);
        ChallengeSize = Get16(39);
        if (ChallengeSize > Length - 43 || (!Step && ChallengeSize < 32))
            goto Done;
        Challenge = Packet + 43;
    }
    Ok = !(Get16(37) & 1);
    if (Ok)
        puts("Signed NTLMv2 session");
    else
        fputs("Refusing guest substitution.\n", stderr);
Done:
    SecureZeroMemory(Password, sizeof(Password));
    if (Auth)
        ntlmssp_destroy_context(Auth);
    smb2_destroy_context(Context);
    return Ok;
}

static BOOL
Name(const char *Text)
{
    int Count, I;
    WCHAR Wide[MAX_PATH];

    Count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, Text, -1, Wide, MAX_PATH);
    if (!Count || Length + Count * 2 + 1 > sizeof(Packet))
        return FALSE;
    if (Length & 1)
        Packet[Length++] = 0;
    for (I = 0; I < Count; I++)
    {
        Put16(Length, Wide[I] == '/' ? '\\' : Wide[I]);
        Length += 2;
    }
    return TRUE;
}

static BOOL
ConnectTree(const char *Host, const char *Share)
{
    char Path[MAX_PATH];

    if (strlen(Host) + strlen(Share) + 4 > sizeof(Path) || strpbrk(Share, "/\\:*?"))
        return FALSE;
    sprintf(Path, "\\\\%s\\%s", Host, Share);
    Begin(0x75, 4);
    Packet[33] = 0xff;
    Put16(39, 1);
    Packet[Length++] = 0;
    if (!Name(Path))
        return FALSE;
    memcpy(Packet + Length, "?????", 6);
    Length += 6;
    if (!Exchange(3, 0))
        return FALSE;
    Tid = Get16(24);
    return TRUE;
}

/* RAP NetShareEnum level 1, as used by Samba-TNG's cli_RNetShareEnum. */
static BOOL
ListShares(void)
{
    static const char Descriptors[] = "WrLeh\0B13BWz";
    const WORD Capacity = 32768;
    DWORD Params, Data, Bytes, Count, Index;
    WORD Status;

    Begin(0x25, 14); /* SMB_COM_TRANSACTION on IPC$ */
    Put16(37, 8);
    Put16(39, Capacity);
    if (!Name("\\PIPE\\LANMAN"))
        return FALSE;
    Params = Length;
    Put16(Params, 0); /* NetShareEnum */
    memcpy(Packet + Params + 2, Descriptors, sizeof(Descriptors));
    Length += 2 + sizeof(Descriptors);
    Put16(Length, 1);
    Put16(Length + 2, Capacity);
    Length += 4;
    Put16(33, (WORD)(Length - Params));
    Put16(51, Get16(33));
    Put16(53, (WORD)Params);
    Put16(57, (WORD)Length);
    if (!Exchange(10, 0))
        return FALSE;

    Params = Get16(41);
    Data = Get16(47);
    Bytes = Get16(45);
    /* Only consume a complete transaction. Never print a partial share list. */
    if (Packet[32] != 10 || Get16(33) != Get16(39) || Get16(35) != Bytes ||
        Get16(43) || Get16(49) || Params < 55 || Get16(39) < 2 ||
        Params + Get16(39) > Length || Bytes > Capacity ||
        (Bytes && (Data < Params + Get16(39) || Data + Bytes > Length)))
        goto Invalid;
    Status = Get16(Params);
    if (Status)
    {
        fprintf(stderr, "RAP NetShareEnum returned %u.\n", Status);
        return FALSE;
    }
    if (Get16(39) != 8)
        goto Invalid;
    Count = Get16(Params + 4);
    if (Count != Get16(Params + 6) || Count > Bytes / 20)
        goto Invalid;

    /* Each 20-byte record starts with a 13-byte, NUL-terminated OEM name. */
    for (Index = 0; Index < Count; Index++)
    {
        const BYTE *Name = Packet + Data + Index * 20;
        if (!*Name || !memchr(Name, 0, 13))
            goto Invalid;
    }
    for (Index = 0; Index < Count; Index++)
    {
        WCHAR Wide[13];
        char Text[13 * 4];
        const char *Name = (const char *)Packet + Data + Index * 20;

        if (!MultiByteToWideChar(CP_OEMCP, 0, Name, -1, Wide, ARRAYSIZE(Wide)) ||
            !WideCharToMultiByte(CP_UTF8, 0, Wide, -1, Text, sizeof(Text), NULL, NULL))
            goto Invalid;
        puts(Text);
    }
    return TRUE;

Invalid:
    fputs("Invalid or incomplete RAP share list.\n", stderr);
    return FALSE;
}

/* FIND_FIRST2 / FIND_NEXT2, SMB_FIND_FILE_BOTH_DIRECTORY_INFO. */
static BOOL
List(const char *Directory)
{
    char Pattern[MAX_PATH];
    WORD Sid = 0;
    DWORD Page;

    if (strlen(Directory) + 4 > sizeof(Pattern))
        return FALSE;
    sprintf(Pattern, "\\%s%s*", Directory, *Directory ? "\\" : "");
    for (Page = 0; Page < 65536; Page++)
    {
        DWORD Params, Data, End, Records, Last, I;

        Begin(0x32, 15);
        Put16(37, 10);
        Put16(39, 32768);
        Packet[59] = 1;
        Put16(61, Page ? 2 : 1);
        Put16(53, 68);
        memset(Packet + Length, 0, 80 - Length);
        Put16(68, Page ? Sid : 0x16);
        Put16(70, 48);
        Put16(72, Page ? 0x104 : 2);
        if (Page)
            Put16(78, 10); /* Continue from last, close at end */
        else
            Put16(74, 0x104);
        Length = 80;
        if (!Name(Page ? "" : Pattern))
            return FALSE;
        Put16(33, (WORD)(Length - 68));
        Put16(51, Get16(33));
        if (!Exchange(10, 0))
            return FALSE;
        Params = Get16(41);
        Data = Get16(47);
        End = Data + Get16(45);
        if (Params < 55 || Params + Get16(39) > Length ||
            Get16(39) < (Page ? 8 : 10) || Get16(33) != Get16(39) ||
            Get16(35) != Get16(45) || End > Length)
            return FALSE;
        if (!Page)
        {
            Sid = Get16(Params);
            Params += 2;
        }
        Records = Get16(Params);
        Last = Get16(Params + 2);
        if (!Records)
            return Last != 0;
        if (Data < 55)
            return FALSE;
        for (I = 0; I < Records; I++)
        {
            WCHAR Wide[MAX_PATH];
            char Text[MAX_PATH * 4];
            DWORD Bytes, Next;

            if (Data + 94 > End)
                return FALSE;
            Next = Get32(Data);
            Bytes = Get32(Data + 60);
            if (!Bytes || Bytes >= sizeof(Wide) || Bytes % 2 || Bytes > End - Data - 94)
                return FALSE;
            memcpy(Wide, Packet + Data + 94, Bytes);
            Wide[Bytes / 2] = 0;
            if (!WideCharToMultiByte(CP_UTF8, 0, Wide, -1, Text, sizeof(Text), NULL, NULL))
                return FALSE;
            if (strcmp(Text, ".") && strcmp(Text, ".."))
                printf("%s %I64u %s\n", Get32(Data + 56) & 16 ? "DIR " : "FILE",
                       ((uint64_t)Get32(Data + 44) << 32) | Get32(Data + 40), Text);
            if (I + 1 < Records && (Next < 94 + Bytes || Next > End - Data))
                return FALSE;
            Data += Next;
        }
        if (Last)
            return TRUE;
    }
    return FALSE;
}

static BOOL
ValidPath(const char *Path)
{
    while (*Path)
    {
        size_t N = strcspn(Path, "\\/");
        if (!N || Path[N - 1] == '.' || Path[N - 1] == ' ' || strcspn(Path, ":*?\"<>|") < N)
            return FALSE;
        Path += N;
        if (*Path && !*++Path)
            return FALSE;
    }
    return TRUE;
}

static int
Connect(char *Host, const char *Share, const char *User, const char *Domain, int Dialect,
        BOOL Encrypt)
{
    if (Encrypt)
        return 2;
    if (!Negotiate(Host))
    {
        fputs("NT1 negotiation failed.\n", stderr);
        return 1;
    }
    if (!Share)
        return 0;
    if (!User || !Login(Host, User, Domain) || !ConnectTree(Host, Share))
    {
        fputs("Connection failed. Check signing, credentials and share name.\n", stderr);
        return 1;
    }
    return 0;
}

static BOOL
Disconnect(void)
{
    if (Key)
    {
        SecureZeroMemory(Key, KeySize);
        free(Key);
    }
    SecureZeroMemory(Packet, sizeof(Packet));
    return Sock == INVALID_SOCKET || !closesocket(Sock);
}

static BOOL
PathAction(enum SMB_ACTION Action, const char *Path, const char *Destination)
{
    BYTE Command;

    if (!ValidPath(Path))
        return FALSE;
    switch (Action)
    {
        case SmbList:
            return List(Path);
        case SmbFile:
        case SmbDirectory:
            Command = 0x08; /* SMB_COM_QUERY_INFORMATION */
            break;
        case SmbMkdir:
            Command = 0x00;
            break;
        case SmbRmdir:
            Command = 0x01;
            break;
        case SmbDelete:
            Command = 0x06;
            break;
        case SmbRename:
            if (!ValidPath(Destination))
                return FALSE;
            Command = 0x07;
            break;
        default:
            return FALSE;
    }
    Begin(Command, Action == SmbDelete || Action == SmbRename);
    if (Packet[32])
        Put16(33, Action == SmbDelete ? 0x06 : 0x16);
    Packet[Length++] = 4; /* SMB_STRING */
    if (!Name(Path))
        return FALSE;
    if (Action == SmbRename)
    {
        Packet[Length++] = 4;
        if (!Name(Destination))
            return FALSE;
    }
    if (Command != 0x08)
        return Exchange(0, 0);
    return Exchange(10, 0) && !!(Get16(33) & FILE_ATTRIBUTE_DIRECTORY) ==
           (Action == SmbDirectory);
}

static WORD Fid;

static BOOL
Close(BOOL Upload)
{
    Begin(4, 3);
    Put16(33, Fid);
    return Exchange(0, 0);
}

static BOOL
Open(const char *Remote, BOOL Upload, uint64_t *Size)
{
    if (!ValidPath(Remote) || (Upload && *Size > UINT32_MAX))
        return FALSE;
    Begin(0xa2, 24);
    Packet[33] = 0xff;
    Put32(48, Upload ? GENERIC_WRITE : GENERIC_READ);
    Put32(60, FILE_ATTRIBUTE_NORMAL);
    Put32(64, FILE_SHARE_READ);
    Put32(68, Upload ? 2 : 1); /* FILE_CREATE or FILE_OPEN, never overwrite */
    Put32(72, 0x40);
    Put32(76, 2);
    if (!Name(Remote))
        return FALSE;
    Put16(38, (WORD)(Length - 86));
    if (!Exchange(34, 0))
        return FALSE;
    Fid = Get16(38);
    if (!Upload)
    {
        if (Get32(92))
        {
            Close(FALSE);
            return FALSE;
        }
        *Size = Get32(88);
    }
    return TRUE;
}

static int
Read(BYTE *Buffer, DWORD Count, uint64_t Offset)
{
    DWORD Data, Done;

    Count = min(Count, min(16384, MaxBuffer - 128));
    Begin(0x2e, 12);
    Packet[33] = 0xff;
    Put16(37, Fid);
    Put32(39, (DWORD)Offset);
    Put16(43, (WORD)Count);
    if (!Exchange(12, 0))
        return -1;
    Data = Get16(45);
    Done = Get16(43);
    if (!Done || Done > Count || Data < 59 || Data + Done > Length)
        return -1;
    memcpy(Buffer, Packet + Data, Done);
    return Done;
}

static int
Write(const BYTE *Buffer, DWORD Count, uint64_t Offset)
{
    Count = min(Count, min(16384, MaxBuffer - 128));
    Begin(0x2f, 14);
    Packet[33] = 0xff;
    Put16(37, Fid);
    Put32(39, (DWORD)Offset);
    Put16(53, (WORD)Count);
    Put16(55, 64);
    Packet[63] = 0;
    memcpy(Packet + 64, Buffer, Count);
    Length = 64 + Count;
    if (!Exchange(6, 0) || Get16(41))
        return -1;
    return Get16(37);
}

const SMB_BACKEND Smb1 = {Connect, Disconnect, ListShares, PathAction, Open, Read, Write, Close};
