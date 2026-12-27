/*
 * PROJECT:     ReactOS CRT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Test localtime with a process-specific daylight bias (CORE-18348)
 * COPYRIGHT:   Copyright 2026 ReactOS contributors
 */

#include <apitest.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void
CheckLocalTime(time_t Stamp, int Month, int Hour, int IsDst)
{
    struct tm *Time = localtime(&Stamp);

    ok(Time != NULL, "localtime failed for month %d\n", Month);
    if (!Time)
        return;

    ok_int(Time->tm_year, 2024 - 1900);
    ok_int(Time->tm_mon, Month - 1);
    ok_int(Time->tm_mday, 15);
    ok_int(Time->tm_hour, Hour);
    ok_int(Time->tm_min, 0);
    ok_int(Time->tm_sec, 0);
    if (IsDst >= 0)
        ok_int(Time->tm_isdst, IsDst);
}

START_TEST(localtime)
{
    /* Noon UTC on January 15 and July 15, away from DST transitions. */
    const time_t Winter = 1705320000;
    const time_t Summer = 1721044800;
    const char *Zone = getenv("TZ");
    char *Saved = malloc(sizeof("TZ=") + (Zone ? strlen(Zone) : 0));
    long SavedBias = _dstbias;
    int Result;

    if (!Saved)
    {
        skip("Cannot save the process time zone\n");
        return;
    }
    strcpy(Saved, "TZ=");
    if (Zone)
        strcat(Saved, Zone);

    /* Initialize the CRT before overriding the bias inherited from the system. */
    ok(localtime(&Summer) != NULL, "Failed to initialize localtime\n");
    trace("Initial daylight bias: %ld seconds\n", _dstbias);

    _dstbias = -3600;
    Result = _putenv("TZ=CET-1CEST");
    ok_int(Result, 0);
    if (Result == 0)
    {
        _tzset();
        CheckLocalTime(Winter, 1, 13, 0);
        CheckLocalTime(Summer, 7, 14, 1);
    }

    /* A new TZ string must preserve an explicitly selected zero bias. */
    _dstbias = 0;
    Result = _putenv("TZ=GMT0BST");
    ok_int(Result, 0);
    if (Result == 0)
    {
        _tzset();
        ok_long(_dstbias, 0);
        CheckLocalTime(Summer, 7, 12, -1);
    }

    Result = _putenv(Saved);
    ok_int(Result, 0);
    free(Saved);
    _tzset();
    _dstbias = SavedBias;
}
