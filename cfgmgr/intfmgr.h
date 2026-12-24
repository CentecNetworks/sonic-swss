#ifndef __INTFMGR__
#define __INTFMGR__

#include "dbconnector.h"
#include "producerstatetable.h"
#include "orch.h"

#include <map>
#include <string>
#include <set>

/* DEVICE_METADATA field controlling gratuitous ARP sending, "enable" (default) or "disable" */
#define GARP_SEND_CFG_FIELD "grat_arp_send"

struct SubIntfInfo
{
    std::string vlanId;
    std::string mtu;
    std::string adminStatus;
    std::string currAdminStatus;
};

typedef std::map<std::string, SubIntfInfo>             SubIntfMap;
typedef std::map<std::string, bool>                    SagIntfMap;

namespace swss {

class IntfMgr : public Orch
{
public:
    IntfMgr(DBConnector *cfgDb, DBConnector *appDb, DBConnector *stateDb, const std::vector<std::string> &tableNames);
    using Orch::doTask;

private:
    ProducerStateTable m_appIntfTableProducer, m_appSagTableProducer;
    Table m_cfgIntfTable, m_cfgVlanIntfTable, m_cfgLagIntfTable, m_cfgLoopbackIntfTable, m_cfgSagTable, m_cfgVlanMemberTable;
    Table m_statePortTable, m_stateLagTable, m_stateVlanTable, m_stateVrfTable, m_stateIntfTable, m_appLagTable;

    Table m_neighTable;

    SubIntfMap m_subIntfList;
    SagIntfMap m_sagIntfList;
    std::set<std::string> m_loopbackIntfList;
    std::set<std::string> m_pendingReplayIntfList;
    std::set<std::string> m_ipv6LinkLocalModeList;
    std::string m_globalArpTimeout;
    std::map<std::string, std::set<std::string>> m_intfLLAddresses;
    std::map<std::string, std::set<std::string>> m_intfV4Addresses;
    std::string mySwitchType;
    bool m_garpEnabled = true;

    void setIntfIp(const std::string &alias, const std::string &opCmd, const IpPrefix &ipPrefix);
    void setIntfVrf(const std::string &alias, const std::string &vrfName);
    void setIntfMac(const std::string &alias, const std::string &macAddr);
    // MPLS is not supported on this platform, re-enable with "#if 1" (see setIntfMpls() in intfmgr.cpp)
#if 0
    bool setIntfMpls(const std::string &alias, const std::string &mpls);
#endif
    void setIntfState(const std::string &alias, bool isUp);
    void setSagFdbEntry(const std::string &op, const std::string &alias, const std::string &mac_str);

    bool doIntfGeneralTask(const std::vector<std::string>& keys, std::vector<FieldValueTuple> data, const std::string& op);
    bool doIntfAddrTask(const std::vector<std::string>& keys, const std::vector<FieldValueTuple>& data, const std::string& op);
    void doSagTask(const std::vector<std::string>& keys, const std::vector<FieldValueTuple>& data, const std::string& op);
    void doTask(Consumer &consumer);
    void doPortTableTask(const std::string& key, std::vector<FieldValueTuple> data, std::string op);
    void doVlanMemberTask(const std::string& key, std::string op);

    void sendGratuitousArp(const std::string &alias, const IpAddress &ip);
    void sendIntfGratuitousArps(const std::string &alias);
    bool isIntfLinkUp(const std::string &alias);
    void onIntfLinkUp(const std::string &alias);

    bool isIntfStateOk(const std::string &alias);
    bool isIntfCreated(const std::string &alias);
    bool isIntfChangeVrf(const std::string &alias, const std::string &vrfName);
    int getIntfIpCount(const std::string &alias);
    void buildIntfReplayList(void);
    void setWarmReplayDoneState();

    void addLoopbackIntf(const std::string &alias);
    void delLoopbackIntf(const std::string &alias);
    void flushLoopbackIntfs(void);

    std::string getIntfAdminStatus(const std::string &alias);
    std::string getIntfMtu(const std::string &alias);
    void addHostSubIntf(const std::string&intf, const std::string &subIntf, const std::string &vlan);
    std::string setHostSubIntfMtu(const std::string &alias, const std::string &mtu, const std::string &parent_mtu);
    bool setIntfAdminStatus(const std::string &alias, const std::string &admin_status);
    std::string setHostSubIntfAdminStatus(const std::string &alias, const std::string &admin_status, const std::string &parent_admin_status);
    void removeHostSubIntf(const std::string &subIntf);
    void setSubIntfStateOk(const std::string &alias);
    void removeSubIntfState(const std::string &alias);
    void delIpv6LinkLocalNeigh(const std::string &alias);

    bool setIntfProxyArp(const std::string &alias, const std::string &proxy_arp);
    bool setIntfGratArp(const std::string &alias, const std::string &grat_arp);
    bool setIntfArpTimeout(const std::string &alias, const std::string &timeout);
    std::string getDefaultArpTimeout();
    void doDeviceMetadataTask(Consumer &consumer);
    void applyGlobalArpTimeout(const std::string &timeout);

    void updateSubIntfAdminStatus(const std::string &alias, const std::string &admin);
    void updateSubIntfMtu(const std::string &alias, const std::string &mtu);
    void updateSagMac(const std::string &macAddr);
    bool enableIpv6Flag(const std::string&);
    void replayLLIntfAddresses(const std::string &alias);

    bool m_replayDone {false};
};

}

#endif
