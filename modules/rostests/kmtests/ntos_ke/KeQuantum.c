/*
 * PROJECT:     ReactOS kernel-mode tests
 * LICENSE:     GPL-2.0-or-later
 * PURPOSE:     Observe priority decay and scheduling across satisfied waits on UP
 */

#include <kmt_test.h>

#define ROUNDS 24
#define STEPS 256
#define CASES 3

typedef struct
{
    KEVENT Ready, Start;
} LANE;

typedef struct
{
    LANE Owner, Peer;
    KMUTEX Mutex;
    KEVENT Signaled;
    volatile LONG Step, Phase;
    LONG Type, First, Last, Drop, Errors;
    LONG Seen, When, Held, OwnerPriority, PeerPriority;
    PKTHREAD OwnerThread;
    volatile BOOLEAN Stop;
} SAMPLE;

static SAMPLE Data;

static VOID
Await(PVOID Object)
{
    KeWaitForSingleObject(Object, Executive, KernelMode, FALSE, NULL);
}

static BOOLEAN
Arm(LANE *Lane)
{
    KeSetEvent(&Lane->Ready, IO_NO_INCREMENT, TRUE);
    KeWaitForSingleObject(&Lane->Start, Executive, KernelMode, FALSE, NULL);
    return !Data.Stop;
}

static VOID NTAPI
Owner(PVOID Context)
{
    LONG i, Type, Priority;
    NTSTATUS Status;
    PKTHREAD Self = KeGetCurrentThread();

    UNREFERENCED_PARAMETER(Context);
    while (Arm(&Data.Owner))
    {
        Type = Data.Type;
        Data.First = KeQueryPriorityThread(Self);
        Data.Drop = 0;
        for (i = 1; i <= STEPS; ++i)
        {
            Data.Step = i;
            Data.Phase = 1;
            if (Type)
            {
                Status = KeWaitForSingleObject(Type == 1 ? (PVOID)&Data.Signaled :
                                               (PVOID)&Data.Mutex,
                                               Executive, KernelMode, FALSE, NULL);
                if (Status != STATUS_SUCCESS)
                {
                    ++Data.Errors;
                    break;
                }
            }
            Data.Phase = 2;
            Priority = KeQueryPriorityThread(Self);
            if (Priority < Data.First && !Data.Drop)
                Data.Drop = i;
            if (Type == 2 && KeReleaseMutex(&Data.Mutex, FALSE) != 0)
                ++Data.Errors;
        }
        Data.Last = KeQueryPriorityThread(Self);
        Data.Phase = 3;
    }
}

static VOID NTAPI
Peer(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    while (Arm(&Data.Peer))
    {
        Data.When = Data.Phase;
        Data.Held = KeReadStateMutex(&Data.Mutex) == 0;
        Data.Seen = Data.Step;
        Data.OwnerPriority = KeQueryPriorityThread(Data.OwnerThread);
        Data.PeerPriority = KeQueryPriorityThread(KeGetCurrentThread());
    }
}

static VOID
InitLane(LANE *Lane)
{
    KeInitializeEvent(&Lane->Start, SynchronizationEvent, FALSE);
    KeInitializeEvent(&Lane->Ready, SynchronizationEvent, FALSE);
}

START_TEST(KeQuantum)
{
    PKTHREAD PeerThread;
    KIRQL Irql;
    LONG Type, Round, Drops, Early, Returned, Before, Owned, Boosted, First;
    LONG Sampled, OwnerAtSwitch, PeerAtSwitch;

    RtlZeroMemory(&Data, sizeof(Data));
    InitLane(&Data.Owner);
    InitLane(&Data.Peer);
    KeInitializeMutex(&Data.Mutex, 0);
    KeInitializeEvent(&Data.Signaled, NotificationEvent, TRUE);
    Data.OwnerThread = KmtStartThread(Owner, NULL);
    if (!Data.OwnerThread)
        return;
    Await(&Data.Owner.Ready);
    PeerThread = KmtStartThread(Peer, NULL);
    if (!PeerThread)
    {
        Data.Stop = TRUE;
        KmtFinishThread(Data.OwnerThread, &Data.Owner.Start);
        return;
    }
    Await(&Data.Peer.Ready);
    for (Type = 0; Type < CASES; ++Type)
    {
        Drops = Early = Returned = Before = Owned = Boosted = First = 0;
        Sampled = OwnerAtSwitch = PeerAtSwitch = 0;
        for (Round = 0; Round < ROUNDS; ++Round)
        {
            Data.Step = Data.Phase = 0;
            Data.Type = Type;
            KeRaiseIrql(DISPATCH_LEVEL, &Irql);
            KeSetEvent(&Data.Owner.Start, 1, FALSE);
            KeSetEvent(&Data.Peer.Start, 1, FALSE);
            KeLowerIrql(Irql);
            Await(&Data.Owner.Ready);
            Await(&Data.Peer.Ready);
            Boosted += Data.First == 9;
            Drops += Data.Drop != 0;
            Early += Data.When == 0;
            Returned += Data.When == 3;
            Before += Data.When == 1;
            Owned += Data.When == 1 && Data.Held;
            if (Data.Drop && !First)
                First = Data.Drop;
            if (Data.When == 1 && !Sampled)
            {
                Sampled = Data.Seen;
                OwnerAtSwitch = Data.OwnerPriority;
                PeerAtSwitch = Data.PeerPriority;
            }
            ok_eq_long(Data.Step, STEPS);
            ok_eq_long(KeReadStateMutex(&Data.Mutex), 1L);
        }
        trace("KQ type=%ld n=%d boosted=%ld drops=%ld first=%ld early=%ld "
              "end=%ld inwait=%ld held=%ld sample=%ld owner=%ld peer=%ld last=%ld\n",
              Type, ROUNDS, Boosted, Drops, First, Early, Returned, Before, Owned,
              Sampled, OwnerAtSwitch, PeerAtSwitch, Data.Last);
    }
    Data.Stop = TRUE;
    KmtFinishThread(PeerThread, &Data.Peer.Start);
    KmtFinishThread(Data.OwnerThread, &Data.Owner.Start);
    ok_eq_long(Data.Errors, 0L);
}
