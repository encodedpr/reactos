/*
 * PROJECT:     ReactOS Applications
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Opt-in NT1 file client for isolated legacy servers
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 */

#include <winsock2.h>
#include <windows.h>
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
    char Password[512] = {0}, Nonce[8];
    BYTE *Blob, *Challenge = NULL;
    WORD Size, ChallengeSize = 0;
    HANDLE Input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD Mode = 0;
    BOOL Console, Ok = FALSE;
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
    Console = GetConsoleMode(Input, &Mode);
    if (Console)
    {
        if (!SetConsoleMode(Input, (Mode | ENABLE_LINE_INPUT) & ~ENABLE_ECHO_INPUT))
            goto Done;
        fputs("Password: ", stderr);
    }
    if (!fgets(Password, sizeof(Password), stdin))
        Password[0] = 0;
    if (Console && !SetConsoleMode(Input, Mode))
        goto Done;
    if (!strchr(Password, '\n'))
        goto Done;
    Password[strcspn(Password, "\r\n")] = 0;
    if (!*Password || !strncmp(Password, "ntlm:", 5))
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
                printf("%s %s\n", Get32(Data + 56) & 16 ? "DIR " : "FILE", Text);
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
Transfer(const char *Remote, const char *Local, BOOL Upload)
{
    HANDLE File = INVALID_HANDLE_VALUE;
    DWORD Offset = 0, Total, Count, Done, Data;
    LARGE_INTEGER Size;
    WORD Fid;
    BOOL Ok = FALSE;

    if (Upload)
    {
        File = CreateFileA(Local, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (File == INVALID_HANDLE_VALUE || GetFileType(File) != FILE_TYPE_DISK ||
            !GetFileSizeEx(File, &Size) || Size.HighPart)
            goto Finish;
    }
    Begin(0xa2, 24);
    Packet[33] = 0xff;
    Put32(48, Upload ? GENERIC_WRITE : GENERIC_READ);
    Put32(60, FILE_ATTRIBUTE_NORMAL);
    Put32(64, FILE_SHARE_READ);
    Put32(68, Upload ? 2 : 1); /* FILE_CREATE or FILE_OPEN, never overwrite */
    Put32(72, 0x40);
    Put32(76, 2);
    if (!Name(Remote))
        goto Finish;
    Put16(38, (WORD)(Length - 86));
    if (!Exchange(34, 0))
        goto Finish;
    Fid = Get16(38);
    if (!Upload)
    {
        if (Get32(92))
            goto Close;
        File = CreateFileA(Local, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (File == INVALID_HANDLE_VALUE || GetFileType(File) != FILE_TYPE_DISK)
            goto Close;
    }
    Total = Upload ? Size.LowPart : Get32(88);
    while (Offset < Total)
    {
        Count = min(Total - Offset, min(16384, MaxBuffer - 128));
        Begin(Upload ? 0x2f : 0x2e, Upload ? 14 : 12);
        Packet[33] = 0xff;
        Put16(37, Fid);
        Put32(39, Offset);
        if (Upload)
        {
            Put16(53, (WORD)Count);
            Put16(55, 64);
            Packet[63] = 0;
            if (!ReadFile(File, Packet + 64, Count, &Done, NULL) || Done != Count)
                goto Close;
            Length = 64 + Count;
            if (!Exchange(6, 0) || Get16(37) != Count || Get16(41))
                goto Close;
        }
        else
        {
            Put16(43, (WORD)Count);
            if (!Exchange(12, 0))
                goto Close;
            Data = Get16(45);
            Done = Get16(43);
            if (!Done || Done > Count || Data < 59 || Data + Done > Length ||
                !WriteFile(File, Packet + Data, Done, &Count, NULL) || Count != Done)
                goto Close;
        }
        Offset += Count;
    }
    Ok = TRUE;
Close:
    Begin(4, 3);
    Put16(33, Fid);
    if (!Exchange(0, 0))
        Ok = FALSE;
Finish:
    if (File != INVALID_HANDLE_VALUE && !CloseHandle(File))
        Ok = FALSE;
    if (Ok)
        printf("%s %lu bytes\n", Upload ? "Uploaded" : "Downloaded", Offset);
    return Ok;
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

int main(int argc, char **argv)
{
    WSADATA Data;
    BOOL Probe = argc == 3 && !strcmp(argv[1], "negotiate");
    BOOL Ls, Get, Put, Ok = FALSE;
    const char *Domain = NULL, *User = NULL, *Remote = "";
    char *Host;

    if (Probe)
        Host = argv[2];
    else
    {
        if (argc < 6 || strcmp(argv[1], "-U") || !*argv[2])
            goto Usage;
        User = argv[2];
        if (!strcmp(argv[3], "-W") && argc >= 8 && *argv[4])
        {
            Domain = argv[4];
            argv += 2;
            argc -= 2;
        }
        Ls = !strcmp(argv[3], "ls") && (argc == 6 || argc == 7);
        Get = !strcmp(argv[3], "get") && argc == 8;
        Put = !strcmp(argv[3], "put") && argc == 8;
        if ((!Ls && !Get && !Put) || !*argv[5] || strpbrk(argv[5], "/\\:*?"))
            goto Usage;
        Host = argv[4];
        if (argc >= 7)
            Remote = argv[Put ? 7 : 6];
        if ((!Ls && !*Remote) || !ValidPath(Remote))
            goto Usage;
    }
    if (getenv("NTLM_USER_FILE") || WSAStartup(MAKEWORD(2, 2), &Data))
        return 1;
    if (Negotiate(Host))
    {
        if (Probe)
            Ok = TRUE;
        else if (Login(Host, User, Domain) && ConnectTree(Host, argv[5]))
            Ok = Ls ? List(Remote) : Transfer(Remote, argv[Put ? 6 : 7], Put);
    }
    if (!Ok)
        fputs("NT1 operation failed. Check server policy, credentials and paths.\n", stderr);
    if (Key)
    {
        SecureZeroMemory(Key, KeySize);
        free(Key);
    }
    SecureZeroMemory(Packet, sizeof(Packet));
    if (Sock != INVALID_SOCKET)
        closesocket(Sock);
    WSACleanup();
    return Ok ? 0 : 1;
Usage:
    puts("Isolated SMB1 servers only. Use an IPv4 address, optionally with :port.");
    puts("smb1client negotiate SERVER");
    puts("smb1client -U USER [-W DOMAIN] ls SERVER SHARE [DIRECTORY]");
    puts("smb1client -U USER [-W DOMAIN] get SERVER SHARE REMOTE LOCAL");
    puts("smb1client -U USER [-W DOMAIN] put SERVER SHARE LOCAL REMOTE");
    puts("Supply a password line on stdin. Transfers create new files only.");
    return 2;
}
