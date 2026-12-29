
#define STANDALONE
#include <apitest.h>

extern void func_GetAdaptersAddresses(void);
extern void func_GetBestRoute(void);
extern void func_GetExtendedTcpTable(void);
extern void func_GetExtendedUdpTable(void);
extern void func_GetInterfaceName(void);
extern void func_GetIpStatistics(void);
extern void func_GetNetworkParams(void);
extern void func_GetOwnerModuleFromTcpEntry(void);
extern void func_GetOwnerModuleFromUdpEntry(void);
extern void func_icmp(void);
extern void func_SendARP(void);
extern void func_GetIpForwardTable_Dhcp(void);
extern void func_IpReleaseAddress(void);

const struct test winetest_testlist[] =
{
    { "IpReleaseAddress", func_IpReleaseAddress },
    { "GetIpForwardTable_Dhcp", func_GetIpForwardTable_Dhcp },
    { "GetAdaptersAddresses",       func_GetAdaptersAddresses },
    { "GetBestRoute",               func_GetBestRoute },
    { "GetExtendedTcpTable",        func_GetExtendedTcpTable },
    { "GetExtendedUdpTable",        func_GetExtendedUdpTable },
    { "GetInterfaceName",           func_GetInterfaceName },
    { "GetIpStatistics",            func_GetIpStatistics },
    { "GetNetworkParams",           func_GetNetworkParams },
    { "GetOwnerModuleFromTcpEntry", func_GetOwnerModuleFromTcpEntry },
    { "GetOwnerModuleFromUdpEntry", func_GetOwnerModuleFromUdpEntry },
    { "icmp",                       func_icmp },
    { "SendARP",                    func_SendARP },

    { 0, 0 }
};

