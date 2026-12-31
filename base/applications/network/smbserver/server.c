/*
 * PROJECT:     ReactOS Applications
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Authenticated foreground SMB2 file server
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 */

#include "server.h"

static const char *User;
static WCHAR Share[MAX_PATH];
static char Password[PASSWORD_SIZE];

int
SmbError(struct smb2_context *Context, uint16_t Command, uint32_t Status)
{
    struct smb2_error_reply Error = {0};
    struct smb2_pdu *Pdu = smb2_cmd_error_reply_async(Context, &Error, Command, Status, NULL, NULL);

    if (!Pdu)
        return -1;
    smb2_set_pdu_message_id(Context, Pdu, smb2_get_last_request_message_id(Context));
    smb2_queue_pdu(Context, Pdu);
    return 1;
}

static void
Connected(struct smb2_context *Context, void *Data)
{
    smb2_set_version(Context, SMB2_VERSION_0210);
    smb2_set_authentication(Context, SMB2_SEC_NTLMSSP);
    smb2_set_sign(Context, 1);
}

static int
Authorize(SESSION, const char *Name, const char *Domain, const char *Workstation)
{
    if (!Name || _stricmp(Name, User))
        return -1;

    /* libsmb2 verifies the NTLMv2 response before calling Established. */
    smb2_set_password(Context, Password);
    return 0;
}

static int
Established(SESSION)
{
    SERVER_FILE *File;

    if (smb2_get_dialect(Context) != SMB2_VERSION_0210 || smb2_get_opaque(Context))
        return -1;
    File = calloc(1, sizeof(*File));
    if (!File)
        return -1;
    smb2_set_opaque(Context, File);
    puts("Authenticated SMB 2.1 session");
    return 0;
}

static int
Logoff(SESSION)
{
    SERVER_FILE *File = smb2_get_opaque(Context);

    if (File)
    {
        ReleaseFile(File);
        free(File);
        smb2_set_opaque(Context, NULL);
    }
    return 0;
}

static int
ConnectTree(COMMAND(tree_connect))
{
    SERVER_FILE *File = smb2_get_opaque(Context);
    WCHAR Path[MAX_PATH], *Name;
    size_t Length = Request->path_length / sizeof(WCHAR);

    if (!File || File->Connected || !Request->path || Length < 5 ||
        (Request->path_length & 1) || Length >= _countof(Path))
        return SmbError(Context, SMB2_TREE_CONNECT, SMB2_STATUS_ACCESS_DENIED);
    memcpy(Path, Request->path, Request->path_length);
    Path[Length] = 0;
    Name = wcschr(Path + 2, L'\\');
    if (Path[0] != L'\\' || Path[1] != L'\\' || !Name || Name == Path + 2 ||
        wcslen(Path) != Length || _wcsicmp(Name + 1, Share))
        return SmbError(Context, SMB2_TREE_CONNECT, SMB2_STATUS_BAD_NETWORK_NAME);

    File->Connected = TRUE;
    Reply->share_type = SMB2_SHARE_TYPE_DISK;
    Reply->maximal_access = FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE;
    return 0;
}

static int
DisconnectTree(SESSION, uint32_t Tree)
{
    SERVER_FILE *File = smb2_get_opaque(Context);

    if (File)
    {
        ReleaseFile(File);
        File->Connected = FALSE;
    }
    return 0;
}

static struct smb2_server_request_handlers Handlers =
{
    .authorize_user = Authorize,
    .session_established = Established,
    .logoff_cmd = Logoff,
    .destruction_event = Logoff,
    .tree_connect_cmd = ConnectTree,
    .tree_disconnect_cmd = DisconnectTree,
    .create_cmd = OpenFileRequest,
    .close_cmd = CloseRequest,
    .query_directory_cmd = QueryDirectory,
    .query_info_cmd = QueryInfo,
    .read_cmd = ReadRequest,
    .write_cmd = WriteRequest,
    .flush_cmd = FlushRequest,
    .set_info_cmd = RenameRequest
};

int
main(int argc, char **argv)
{
    struct smb2_server Server = {0};
    WSADATA Wsa;
    int Result = 1;
    unsigned long Port = 445;
    char *End;

    if (argc == 9 && !strcmp(argv[7], "-p"))
    {
        Port = strtoul(argv[8], &End, 10);
        if (*End || !Port || Port > 65535)
            return 2;
        argc -= 2;
    }
    if (argc != 7 || strcmp(argv[1], "-i") || strcmp(argv[3], "-u") ||
        !*argv[4] || !_stricmp(argv[4], "Guest") || !*argv[5] ||
        strpbrk(argv[5], "\\/:*?\"<>|") || !strcmp(argv[5], ".") || !strcmp(argv[5], "..") ||
        !MultiByteToWideChar(CP_ACP, 0, argv[5], -1, Share, _countof(Share)) ||
        !SetRoot(argv[6]))
    {
        fputs("Usage: smbserver -i IPV4 -u USER SHARE DRIVE:\\DIRECTORY [-p PORT]\n", stderr);
        return 2;
    }
    if (getenv("NTLM_USER_FILE"))
    {
        fputs("Unset NTLM_USER_FILE before running smbserver.\n", stderr);
        return 2;
    }
    if (WSAStartup(MAKEWORD(2, 2), &Wsa))
        return 1;
    setvbuf(stdout, NULL, _IONBF, 0);
    Server.bind_address = inet_addr(argv[2]);
    if (!Server.bind_address || Server.bind_address == INADDR_NONE)
        fputs("Specify a single local IPv4 address.\n", stderr);
    else if (ReadPassword(Password))
    {
        User = argv[4];
        Server.port = (uint16_t)Port;
        Server.handlers = &Handlers;
        Server.signing_enabled = 1;
        Server.max_read_size = Server.max_write_size = Server.max_transact_size = 65536;
        printf("Serving \\\\%s\\%s on port %lu (signed SMB 2.1)\n", argv[2], argv[5], Port);
        Result = smb2_serve_port(&Server, 4, Connected, NULL);
        if (Result)
            fprintf(stderr, "SMB server stopped (%d) %s\n", Result, Server.error);
    }
    SecureZeroMemory(Password, sizeof(Password));
    WSACleanup();
    return Result != 0;
}
