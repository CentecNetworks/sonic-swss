#ifndef __NBRMGR__
#define __NBRMGR__

#include <string>
#include <map>
#include <set>

#include "dbconnector.h"
#include "producerstatetable.h"
#include "orch.h"
#include "netmsg.h"
#include "ipaddress.h"

using namespace std;

namespace swss {

class NbrMgr : public Orch
{
public:
    NbrMgr(DBConnector *cfgDb, DBConnector *appDb, DBConnector *stateDb, const std::vector<std::string> &tableNames);
    using Orch::doTask;

    void doTask(Consumer &consumer);
    bool isNeighRestoreDone();

private:
    void reconcileNeighResolveTable(DBConnector *appDb);
    bool isIntfStateOk(const std::string &alias);
    bool isSubnetConfigured(const std::string &alias, const IpAddress &ip);
    bool setNeighbor(const std::string& alias, const IpAddress& ip, const MacAddress& mac);
    bool delNeighbor(const std::string& alias, const IpAddress& ip);
    bool setFailedNeighborIncomplete(const std::string& alias, const IpAddress& ip);
    bool sendNeighborSolicitation(const std::string& alias, const IpAddress &ip);
    void processKernelFailedNeighbor(const std::string& key, const std::string &tableSeparator);
    void holdNeighEntry(const std::string &key, const std::string &reason);

    vector<string> parseAliasIp(const string &app_db_nbr_tbl_key, const char *delimiter);

    void doResolveNeighTask(Consumer &consumer);
    void doKernelFailedNeighTask(Consumer &consumer);
    void doSetNeighTask(Consumer &consumer);
    void doTask(Consumer &consumer);
    void doStateSystemNeighTask(Consumer &consumer);
    void doStateIntfTableTask(Consumer &consumer);
    void doStatePortTableTask(Consumer &consumer);
    void replayStaticNeighbors(const std::string &portName);
    bool getVoqInbandInterfaceName(string &nbr_odev, string &ibiftype);
    bool addKernelRoute(string odev, IpAddress ip_addr);
    bool delKernelRoute(IpAddress ip_addr);
    bool addKernelNeigh(string odev, IpAddress ip_addr, MacAddress mac_addr);
    bool delKernelNeigh(string odev, IpAddress ip_addr);
    bool isIntfOperUp(const std::string &alias);
    unique_ptr<Table> m_cfgVoqInbandInterfaceTable;

    Table m_statePortTable, m_stateLagTable, m_stateVlanTable, m_stateIntfTable, m_stateNeighRestoreTable;
    Table m_cfgNeighTable;
    std::map<std::string, std::string> m_holdReason;
    struct nl_sock *m_nl_sock;
};

}

#endif // __NBRMGR__
