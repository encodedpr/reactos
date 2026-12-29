/*
 * PROJECT:     ReactOS DNS Server
 * LICENSE:     BSD-3-Clause
 * PURPOSE:     Validate DNS wire messages and encode local A and PTR answers
 *
 * Adapted from Unbound 1.26.3, util/data/dname.c (query_dname_len,
 * pkt_dname_len_budget) and util/data/msgparse.c (skip_pkt_rr, skip_ttl_rdata).
 * Use offsets into immutable messages instead of sldns buffers. Preserve
 * upstream RDATA verbatim and check its envelope before forwarding.
 *
 * Copyright (c) 2007, NLnet Labs. All rights reserved.
 *
 * This software is open source.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * Redistributions of source code must retain the above copyright notice,
 * this list of conditions and the following disclaimer.
 *
 * Redistributions in binary form must reproduce the above copyright notice,
 * this list of conditions and the following disclaimer in the documentation
 * and/or other materials provided with the distribution.
 *
 * Neither the name of the NLNET LABS nor the names of its contributors may
 * be used to endorse or promote products derived from this software without
 * specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
 * TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "wire.h"
#include <string.h>

static USHORT
Read16(const BYTE *Data)
{
    return (USHORT)((Data[0] << 8) | Data[1]);
}

static VOID
Write16(BYTE *Data, USHORT Value)
{
    Data[0] = (BYTE)(Value >> 8);
    Data[1] = (BYTE)Value;
}

/* A question starts the packet's name space and cannot refer to an earlier name.
 * A compressed RR owner consumes only the bytes through its first pointer. */
static INT
ReadName(const BYTE *Data, INT Size, INT Pos, CHAR *Name, INT *Budget)
{
    INT Expanded = 0, Pointers = 0, End = 0, Used = 0;

    while (Pos < Size)
    {
        BYTE Length = Data[Pos++];
        if ((Length & 0xc0) == 0xc0)
        {
            INT Target;

            if (Name || Pos >= Size || ++Pointers > 256 || --(*Budget) < 0)
                return 0;
            Target = ((Length & 0x3f) << 8) | Data[Pos];
            if (Target < 12 || Target >= Pos - 1)
                return 0;
            if (!End)
                End = Pos + 1;
            Pos = Target;
            continue;
        }
        Expanded += Length + 1;
        if (Length > 63 || Expanded > 255 || Length > Size - Pos)
            return 0;
        if (!Length)
        {
            if (Name)
                Name[Used] = 0;
            return End ? End : Pos;
        }
        if (Name)
        {
            INT Index;

            if (Used)
                Name[Used++] = '.';
            for (Index = 0; Index < Length; ++Index)
            {
                BYTE Ch = Data[Pos + Index];

                /* Keep dotted lookup keys unambiguous, including the zone boundary. */
                if (Ch == 0 || Ch == '.')
                    return 0;
                Name[Used++] = (CHAR)((Ch >= 'A' && Ch <= 'Z') ? Ch + ('a' - 'A') : Ch);
            }
        }
        Pos += Length;
    }
    return 0;
}

static BOOL
ReadQuestion(const BYTE *Data, INT Size, DNS_QUESTION *Question)
{
    INT Pos;

    if (Size < 17 || Size > 65535 || Read16(Data + 4) != 1)
        return FALSE;
    Pos = ReadName(Data, Size, 12, Question->Name, NULL);
    if (!Pos || Size - Pos < 4)
        return FALSE;
    Question->Type = Read16(Data + Pos);
    Question->Class = Read16(Data + Pos + 2);
    Question->UdpSize = 512;
    Question->End = Pos + 4;
    return Question->Type != 0 && Question->Class != 0;
}

static BOOL
CheckRecords(const BYTE *Data, INT Size, DNS_QUESTION *Question, BOOL Response)
{
    INT Pos = Question->End, Section, Budget = 2048;
    BOOL HaveOpt = FALSE;

    for (Section = 6; Section <= 10; Section += 2)
    {
        INT Count = Read16(Data + Section);

        while (Count--)
        {
            INT Owner = Pos, End, Length;
            USHORT Type;

            Pos = ReadName(Data, Size, Pos, NULL, &Budget);
            if (!Pos || Size - Pos < 10)
                return FALSE;
            Type = Read16(Data + Pos);
            Length = Read16(Data + Pos + 8);
            End = Pos + 10 + Length;
            if (End > Size)
                return FALSE;
            if (Type == 41)
            {
                if (Section != 10 || HaveOpt || Data[Owner] || Data[Pos + 5] ||
                    (!Response && Data[Pos + 4]))
                    return FALSE;
                HaveOpt = TRUE;
                Question->UdpSize = Read16(Data + Pos + 2);
                if (Question->UdpSize < 512)
                    Question->UdpSize = 512;
                Pos += 10;
                while (Pos < End)
                {
                    if (End - Pos < 4)
                        return FALSE;
                    Pos += 4 + Read16(Data + Pos + 2);
                    if (Pos > End)
                        return FALSE;
                }
            }
            else if (!Response)
                return FALSE;
            Pos = End;
        }
    }
    return Pos == Size;
}

INT
DnsQuestion(const BYTE *Data, INT Size, DNS_QUESTION *Question)
{
    return ReadQuestion(Data, Size, Question) && !(Data[2] & 0xfe) && !(Data[3] & 0xcf) &&
           CheckRecords(Data, Size, Question, FALSE);
}

BOOL
DnsResponse(const BYTE *Data, INT Size, const BYTE *Query, INT QuerySize)
{
    DNS_QUESTION Request, Reply;

    if (!DnsQuestion(Query, QuerySize, &Request) || !ReadQuestion(Data, Size, &Reply) ||
        Read16(Data) != Read16(Query) || (Data[2] & 0xf8) != 0x80 || (Data[3] & 0x40) ||
        Request.Type != Reply.Type || Request.Class != Reply.Class ||
        strcmp(Request.Name, Reply.Name))
        return FALSE;

    /* TC can interrupt a record. The caller must retry over TCP before using the answer. */
    return (Data[2] & 2) || CheckRecords(Data, Size, &Reply, TRUE);
}

static INT
WriteName(BYTE *Data, const CHAR *Name)
{
    INT Pos = 0;

    while (*Name)
    {
        INT Start = Pos++;

        while (*Name && *Name != '.')
        {
            if (Pos >= 254 || Pos - Start > 63)
                return 0;
            Data[Pos++] = (BYTE)*Name++;
        }
        if (Pos == Start + 1)
            return 0;
        Data[Start] = (BYTE)(Pos - Start - 1);
        if (*Name)
            Name++;
    }
    Data[Pos++] = 0;
    return Pos;
}

INT
DnsAnswer(const BYTE *Query, INT QuerySize, BYTE *Reply, INT Capacity,
          INT Rcode, ULONG Address, const CHAR *PtrName, ULONG Ttl)
{
    DNS_QUESTION Question;
    BYTE Name[255], Do = 0;
    INT Pos, Length = 0;
    BOOL Edns;

    if (Rcode < 0 || Rcode > 15 || !DnsQuestion(Query, QuerySize, &Question))
        return 0;
    Pos = Question.End;
    Edns = Pos < QuerySize;
    if (Edns)
        Do = Query[Pos + 7] & 0x80;
    if (Address || PtrName)
    {
        if (Rcode || Question.Class != 1 || (Address && PtrName) ||
            Question.Type != (Address ? 1 : 12))
            return 0;
        Length = Address ? 4 : WriteName(Name, PtrName);
        if (!Length)
            return 0;
    }
    if (Capacity < Pos + (Length ? 12 + Length : 0) + (Edns ? 11 : 0))
        return 0;

    memmove(Reply, Query, Pos);
    Reply[2] = 0x80 | (Reply[2] & 1);
    Reply[3] = (BYTE)(0x80 | (Reply[3] & 0x10) | Rcode);
    Write16(Reply + 6, Length != 0);
    if (Length)
    {
        Write16(Reply + Pos, 0xc00c);
        Write16(Reply + Pos + 2, Question.Type);
        Write16(Reply + Pos + 4, 1);
        Write16(Reply + Pos + 6, (USHORT)(Ttl >> 16));
        Write16(Reply + Pos + 8, (USHORT)Ttl);
        Write16(Reply + Pos + 10, (USHORT)Length);
        Pos += 12;
        if (Address)
            memcpy(Reply + Pos, &Address, 4);
        else
            memcpy(Reply + Pos, Name, Length);
        Pos += Length;
    }
    if (Edns)
    {
        /* Only echo DO. Request options belong to the client, not the local answer. */
        memset(Reply + Pos, 0, 11);
        Write16(Reply + Pos + 1, 41);
        Write16(Reply + Pos + 3, 1232);
        Reply[Pos + 7] = Do;
        Pos += 11;
    }
    return Pos;
}
