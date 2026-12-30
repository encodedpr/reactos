/*
 * PROJECT:     ReactOS MSV1_0 API Tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Check MSV1_0's LSA and user-mode entry points
 * COPYRIGHT:   See the project history for authorship
 */

#include <apitest.h>
#include <ntstatus.h>
#define WIN32_NO_STATUS
#define SECURITY_WIN32
#include <security.h>
#include <ntsecapi.h>
#include <ntsecpkg.h>
#include <rpc.h>
#include <wchar.h>

static void
TestPackageInfo(SpGetInfoFn *GetInfo)
{
    SecPkgInfoW Info = { 0 };
    NTSTATUS Status;

    /* A populated callback slot can still point to a stub. Ask for metadata only. */
    Status = GetInfo(&Info);
    ok_ntstatus(Status, STATUS_SUCCESS);
    if (Status != STATUS_SUCCESS)
        return;

    trace("NTLM capabilities %#lx, maximum token %lu\n", Info.fCapabilities, Info.cbMaxToken);
    ok(Info.fCapabilities != 0, "Empty package capabilities\n");
    ok(Info.Name != NULL, "Missing package name\n");
    if (Info.Name)
        ok_wstr(Info.Name, L"NTLM");
    ok_int(Info.wVersion, SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION);
    ok_int(Info.wRPCID, RPC_C_AUTHN_WINNT);
    ok(Info.cbMaxToken != 0, "Empty token size\n");
}

static void
TestLsaMode(HMODULE Module)
{
    SpLsaModeInitializeFn Initialize;
    PSECPKG_FUNCTION_TABLE Table = NULL;
    ULONG Version = 0, Count = 0;
    NTSTATUS Status;

    Initialize = (SpLsaModeInitializeFn)GetProcAddress(Module, "SpLsaModeInitialize");
    ok(Initialize != NULL, "Missing SpLsaModeInitialize\n");
    if (!Initialize)
        return;

    Status = Initialize(SECPKG_INTERFACE_VERSION, &Version, &Table, &Count);
    ok_ntstatus(Status, STATUS_SUCCESS);
    if (Status != STATUS_SUCCESS)
        return;

    /* Later systems can return an extended table. Inspect only its original prefix. */
    trace("LSA version %#lx, %lu tables\n", Version, Count);
    ok(Version >= SECPKG_INTERFACE_VERSION, "Invalid LSA version %#lx\n", Version);
    ok(Count != 0 && Table != NULL, "Missing LSA table\n");
    if (!Count || !Table || Version < SECPKG_INTERFACE_VERSION)
        return;

    ok(Table->Initialize != NULL, "Missing Initialize\n");
    ok(Table->SpAcquireCredentialsHandle != NULL, "Missing SpAcquireCredentialsHandle\n");
    ok(Table->FreeCredentialsHandle != NULL, "Missing FreeCredentialsHandle\n");
    ok(Table->InitLsaModeContext != NULL, "Missing InitLsaModeContext\n");
    ok(Table->AcceptLsaModeContext != NULL, "Missing AcceptLsaModeContext\n");
    ok(Table->DeleteContext != NULL, "Missing DeleteContext\n");
    ok(Table->GetInfo != NULL, "Missing GetInfo\n");
    if (Table->GetInfo)
    {
        StartSeh()
            TestPackageInfo(Table->GetInfo);
        EndSeh(STATUS_SUCCESS);
    }
}

static void
TestUserMode(HMODULE Module)
{
    SpUserModeInitializeFn Initialize;
    PSECPKG_USER_FUNCTION_TABLE Table = NULL;
    ULONG Version = 0, Count = 0;
    NTSTATUS Status;

    Initialize = (SpUserModeInitializeFn)GetProcAddress(Module, "SpUserModeInitialize");
    ok(Initialize != NULL, "Missing SpUserModeInitialize\n");
    if (!Initialize)
        return;

    Status = Initialize(SECPKG_INTERFACE_VERSION, &Version, &Table, &Count);
    ok_ntstatus(Status, STATUS_SUCCESS);
    if (Status != STATUS_SUCCESS)
        return;

    trace("User version %#lx, %lu tables\n", Version, Count);
    ok(Version >= SECPKG_INTERFACE_VERSION, "Invalid user version %#lx\n", Version);
    ok(Count != 0 && Table != NULL, "Missing user table\n");
    if (!Count || !Table || Version < SECPKG_INTERFACE_VERSION)
        return;

    /* These callbacks need a live provider instance or an established context. */
    ok(Table->InstanceInit != NULL, "Missing InstanceInit\n");
    ok(Table->InitUserModeContext != NULL, "Missing InitUserModeContext\n");
    ok(Table->DeleteUserModeContext != NULL, "Missing DeleteUserModeContext\n");
    ok(Table->SpQueryContextAttributes != NULL, "Missing SpQueryContextAttributes\n");
    ok(Table->MakeSignature != NULL, "Missing MakeSignature\n");
    ok(Table->VerifySignature != NULL, "Missing VerifySignature\n");
    ok(Table->SealMessage != NULL, "Missing SealMessage\n");
    ok(Table->UnsealMessage != NULL, "Missing UnsealMessage\n");
}

START_TEST(initialize)
{
    HMODULE Module = LoadLibraryW(L"msv1_0.dll");

    /* Query the module directly so a second NTLM provider cannot mask missing callbacks. */
    ok(Module != NULL, "Could not load msv1_0.dll, error %lu\n", GetLastError());
    if (!Module)
        return;

    TestLsaMode(Module);
    TestUserMode(Module);
    FreeLibrary(Module);
}
