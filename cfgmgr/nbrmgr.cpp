#include <arpa/inet.h>
#include <netinet/in.h>
#include <net/if.h>
#include <unistd.h>
#include <linux/neighbour.h>
#include <netlink/msg.h>

#include "logger.h"
#include "tokenize.h"
#include "ipprefix.h"
#include "macaddress.h"
#include "nbrmgr.h"
#include "exec.h"
#include "shellcmd.h"
#include "subscriberstatetable.h"

using namespace swss;

static constexpr const char *NDISC6_CMD = "/usr/bin/ndisc6";
static constexpr int NDISC6_NO_RESPONSE = 2;

static bool send_message(struct nl_sock *sk, struct nl_msg *msg)
{
    bool rc = false;
    int err = 0;

    do
    {
        if (!sk)
        {
            SWSS_LOG_ERROR("Netlink socket null pointer");
            break;
        }

        if ((err = nl_send_auto(sk, msg)) < 0)
        {
            SWSS_LOG_ERROR("Netlink send message failed, error '%s'", nl_geterror(err));
            break;
        }

        rc = true;
    } while(0);

    nlmsg_free(msg);
    return rc;
}

NbrMgr::NbrMgr(DBConnector *cfgDb, DBConnector *appDb, DBConnector *stateDb, const vector<string> &tableNames) :
        Orch(cfgDb, tableNames),
        m_statePortTable(stateDb, STATE_PORT_TABLE_NAME),
        m_stateLagTable(stateDb, STATE_LAG_TABLE_NAME),
        m_stateVlanTable(stateDb, STATE_VLAN_TABLE_NAME),
        m_stateIntfTable(stateDb, STATE_INTERFACE_TABLE_NAME),
        m_stateNeighRestoreTable(stateDb, STATE_NEIGH_RESTORE_TABLE_NAME),
        m_cfgNeighTable(cfgDb, CFG_NEIGH_TABLE_NAME)
{
    int err = 0;

    m_nl_sock = nl_socket_alloc();
    if (!m_nl_sock)
    {
        SWSS_LOG_ERROR("Netlink socket alloc failed");
    }
    else if ((err = nl_connect(m_nl_sock, NETLINK_ROUTE)) < 0)
    {
        SWSS_LOG_ERROR("Netlink socket connect failed, error '%s'", nl_geterror(err));
    }

    auto consumerStateTable = new swss::ConsumerStateTable(appDb, APP_NEIGH_RESOLVE_TABLE_NAME,
                              TableConsumable::DEFAULT_POP_BATCH_SIZE, default_orch_pri);
    auto consumer = new Consumer(consumerStateTable, this, APP_NEIGH_RESOLVE_TABLE_NAME);
    Orch::addExecutor(consumer);

    /*
     * Interface IP change driven reconciliation for static neighbors.
     * intfmgrd maintains STATE_DB INTERFACE_TABLE entries ("alias" for
     * interface readiness and "alias|ip_prefix" per effective IP prefix).
     * Subscribing here (with initial dump) lets nbrmgrd withdraw static
     * neighbors whose subnet support is gone and re-apply the ones whose
     * gate now passes, e.g. across "config interface vrf bind" flows.
     */
    auto stateIntfSubscriberStateTable = new swss::SubscriberStateTable(stateDb, STATE_INTERFACE_TABLE_NAME,
                              TableConsumable::DEFAULT_POP_BATCH_SIZE, default_orch_pri);
    auto stateIntfConsumer = new Consumer(stateIntfSubscriberStateTable, this, STATE_INTERFACE_TABLE_NAME);
    Orch::addExecutor(stateIntfConsumer);

    /*
     * Port/LAG link state driven replay for static neighbors. The kernel
     * flushes every neighbor entry (including NUD_PERMANENT) when a netdev
     * goes down, and nothing else re-programs the static ones when the
     * interface returns: neither CONFIG_DB nor STATE_DB INTERFACE_TABLE
     * changes because the configuration and the IP addresses stay in place.
     * VLAN interfaces are not covered on purpose: their netdev never goes
     * down with a member link, so the kernel does not flush their neighbors.
     */
    auto statePortSubscriberStateTable = new swss::SubscriberStateTable(stateDb, STATE_PORT_TABLE_NAME,
                              TableConsumable::DEFAULT_POP_BATCH_SIZE, default_orch_pri);
    auto statePortConsumer = new Consumer(statePortSubscriberStateTable, this, STATE_PORT_TABLE_NAME);
    Orch::addExecutor(statePortConsumer);

    auto stateLagSubscriberStateTable = new swss::SubscriberStateTable(stateDb, STATE_LAG_TABLE_NAME,
                              TableConsumable::DEFAULT_POP_BATCH_SIZE, default_orch_pri);
    auto stateLagConsumer = new Consumer(stateLagSubscriberStateTable, this, STATE_LAG_TABLE_NAME);
    Orch::addExecutor(stateLagConsumer);

    Table cfgPeerSwitchTable(cfgDb, CFG_PEER_SWITCH_TABLE_NAME);
    vector<string> peerSwitchKeys;
    cfgPeerSwitchTable.getKeys(peerSwitchKeys);
    if (!peerSwitchKeys.empty())
    {
        auto failedNeighConsumerStateTable = new swss::ConsumerStateTable(
            appDb, APP_NEIGH_FAILED_TABLE_NAME, TableConsumable::DEFAULT_POP_BATCH_SIZE, default_orch_pri);
        auto failedNeighConsumer = new Consumer(
            failedNeighConsumerStateTable, this, APP_NEIGH_FAILED_TABLE_NAME);
        Orch::addExecutor(failedNeighConsumer);
    }

    /* Reconcile any pending entries in NEIGH_RESOLVE_TABLE from before restart */
    reconcileNeighResolveTable(appDb);

    string swtype;
    Table cfgDeviceMetaDataTable(cfgDb, CFG_DEVICE_METADATA_TABLE_NAME);
    if(cfgDeviceMetaDataTable.hget("localhost", "switch_type", swtype))
    {
        //If this is voq system, let the neighbor manager subscribe to state of SYSTEM_NEIGH
        //entries. This is used to program static neigh and static route in kernel for remote neighbors.
        if(swtype == "voq")
        {
            string tableName = STATE_SYSTEM_NEIGH_TABLE_NAME;
            Orch::addExecutor(new Consumer(new SubscriberStateTable(stateDb, tableName, TableConsumable::DEFAULT_POP_BATCH_SIZE, 0), this, tableName));
            m_cfgVoqInbandInterfaceTable = unique_ptr<Table>(new Table(cfgDb, CFG_VOQ_INBAND_INTERFACE_TABLE_NAME));
        }
    }
}

bool NbrMgr::isIntfStateOk(const string &alias)
{
    vector<FieldValueTuple> temp;

    if (m_stateIntfTable.get(alias, temp))
    {
        SWSS_LOG_DEBUG("Intf %s is ready", alias.c_str());
        return true;
    }

    return false;
}

bool NbrMgr::isNeighRestoreDone()
{
    string value;

    m_stateNeighRestoreTable.hget("Flags", "restored", value);
    if (value == "true")
    {
        SWSS_LOG_INFO("Kernel neighbor table restore is done");
        return true;
    }

    return false;
}

/*
 * Gate for static neighbor programming: the neighbor IP must fall into
 * one of the prefixes already effective on the interface. STATE_DB
 * INTERFACE_TABLE "<alias>|<ip_prefix>" entries are written by intfmgrd
 * once the prefix is on the kernel interface and has been announced to
 * orchagent, which makes this check an "already effective" criterion
 * rather than a "configured" one. Link-local prefixes never back a
 * static neighbor.
 */
bool NbrMgr::isSubnetConfigured(const string &alias, const IpAddress &ip)
{
    vector<string> keys;
    m_stateIntfTable.getKeys(keys);

    string aliasPrefix = alias + state_db_key_delimiter;

    for (const auto &key : keys)
    {
        /* Only examine the ip-prefix entries of this interface, e.g. "Vlan1000|192.168.0.1/24" */
        if (key.size() <= aliasPrefix.size() ||
            key.compare(0, aliasPrefix.size(), aliasPrefix) != 0)
        {
            continue;
        }

        IpPrefix ip_prefix;
        try
        {
            ip_prefix = IpPrefix(key.substr(aliasPrefix.size()));
        }
        catch (const std::invalid_argument& e)
        {
            continue;
        }

        if (ip_prefix.getIp().getAddrScope() == IpAddress::AddrScope::LINK_SCOPE)
        {
            continue;
        }

        if (ip_prefix.isAddressInSubnet(ip))
        {
            return true;
        }
    }

    return false;
}

/*
 * A held static neighbor entry retries every doTask round; log at NOTICE
 * only when the entry starts being held or the hold reason changes, and
 * keep the per-second retries at DEBUG level.
 */
void NbrMgr::holdNeighEntry(const string &key, const string &reason)
{
    auto it = m_holdReason.find(key);
    if (it == m_holdReason.end() || it->second != reason)
    {
        SWSS_LOG_NOTICE("Static neighbor '%s' on hold: %s", key.c_str(), reason.c_str());
        m_holdReason[key] = reason;
    }
    else
    {
        SWSS_LOG_DEBUG("Static neighbor '%s' on hold: %s", key.c_str(), reason.c_str());
    }
}

bool NbrMgr::setNeighbor(const string& alias, const IpAddress& ip, const MacAddress& mac)
{
    SWSS_LOG_ENTER();

    struct nl_msg *msg = nlmsg_alloc();
    if (!msg)
    {
        SWSS_LOG_ERROR("Netlink message alloc failed for '%s'", ip.to_string().c_str());
        return false;
    }

    auto flags = (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE);

    struct nlmsghdr *hdr = nlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, RTM_NEWNEIGH, 0, flags);
    if (!hdr)
    {
        SWSS_LOG_ERROR("Netlink message header alloc failed for '%s'", ip.to_string().c_str());
        nlmsg_free(msg);
        return false;
    }

    struct ndmsg *nd_msg = static_cast<struct ndmsg *>
                           (nlmsg_reserve(msg, sizeof(struct ndmsg), NLMSG_ALIGNTO));
    if (!nd_msg)
    {
        SWSS_LOG_ERROR("Netlink ndmsg reserve failed for '%s'", ip.to_string().c_str());
        nlmsg_free(msg);
        return false;
    }

    memset(nd_msg, 0, sizeof(struct ndmsg));

    nd_msg->ndm_ifindex = if_nametoindex(alias.c_str());

    auto addr_len = ip.isV4()? sizeof(struct in_addr) : sizeof(struct in6_addr);

    struct rtattr *rta = static_cast<struct rtattr *>
                         (nlmsg_reserve(msg, sizeof(struct rtattr) + addr_len, NLMSG_ALIGNTO));
    if (!rta)
    {
        SWSS_LOG_ERROR("Netlink rtattr (IP) failed for '%s'", ip.to_string().c_str());
        nlmsg_free(msg);
        return false;
    }

    rta->rta_type = NDA_DST;
    rta->rta_len = static_cast<short>(RTA_LENGTH(addr_len));

    nd_msg->ndm_type = RTN_UNICAST;
    auto ip_addr = ip.getIp();

    if (ip.isV4())
    {
        nd_msg->ndm_family = AF_INET;
        memcpy(RTA_DATA(rta), &ip_addr.ip_addr.ipv4_addr, addr_len);
    }
    else
    {
        nd_msg->ndm_family = AF_INET6;
        memcpy(RTA_DATA(rta), &ip_addr.ip_addr.ipv6_addr, addr_len);
    }

    if (!mac)
    {
        /*
         * If mac is not provided, expected to resolve the MAC
         */
        nd_msg->ndm_state = NUD_DELAY;
        nd_msg->ndm_flags = NTF_USE;

        SWSS_LOG_INFO("Resolve request for '%s'", ip.to_string().c_str());
    }
    else
    {
        SWSS_LOG_INFO("Set mac address '%s'", mac.to_string().c_str());

        nd_msg->ndm_state = NUD_PERMANENT;

        auto mac_len = ETHER_ADDR_LEN;
        auto mac_addr = mac.getMac();

        struct rtattr *rta = static_cast<struct rtattr *>
                             (nlmsg_reserve(msg, sizeof(struct rtattr) + mac_len, NLMSG_ALIGNTO));
        if (!rta)
        {
            SWSS_LOG_ERROR("Netlink rtattr (MAC) failed for '%s'", ip.to_string().c_str());
            nlmsg_free(msg);
            return false;
        }

        rta->rta_type = NDA_LLADDR;
        rta->rta_len = static_cast<short>(RTA_LENGTH(mac_len));
        memcpy(RTA_DATA(rta), mac_addr, mac_len);
    }

    return send_message(m_nl_sock, msg);
}

/*
 * Remove a static neighbor from the kernel with RTM_DELNEIGH. The removal
 * propagates to APPL_DB and the ASIC through the existing neighsyncd ->
 * NeighOrch path. Mirrors setNeighbor() but keeps the message minimal:
 * family, ifindex and NDA_DST are all the kernel needs to delete a
 * NUD_PERMANENT entry.
 */
bool NbrMgr::delNeighbor(const string& alias, const IpAddress& ip)
{
    SWSS_LOG_ENTER();

    struct nl_msg *msg = nlmsg_alloc();
    if (!msg)
    {
        SWSS_LOG_ERROR("Netlink message alloc failed for '%s'", ip.to_string().c_str());
        return false;
    }

    auto flags = (NLM_F_REQUEST | NLM_F_ACK);

    struct nlmsghdr *hdr = nlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, RTM_DELNEIGH, 0, flags);
    if (!hdr)
    {
        SWSS_LOG_ERROR("Netlink message header alloc failed for '%s'", ip.to_string().c_str());
        nlmsg_free(msg);
        return false;
    }

    struct ndmsg *nd_msg = static_cast<struct ndmsg *>
                           (nlmsg_reserve(msg, sizeof(struct ndmsg), NLMSG_ALIGNTO));
    if (!nd_msg)
    {
        SWSS_LOG_ERROR("Netlink ndmsg reserve failed for '%s'", ip.to_string().c_str());
        nlmsg_free(msg);
        return false;
    }

    memset(nd_msg, 0, sizeof(struct ndmsg));

    nd_msg->ndm_ifindex = if_nametoindex(alias.c_str());
    if (nd_msg->ndm_ifindex == 0)
    {
        SWSS_LOG_ERROR("Interface '%s' does not exist for neighbor '%s'",
                       alias.c_str(), ip.to_string().c_str());
        nlmsg_free(msg);
        return false;
    }

    auto addr_len = ip.isV4()? sizeof(struct in_addr) : sizeof(struct in6_addr);

    struct rtattr *rta = static_cast<struct rtattr *>
                         (nlmsg_reserve(msg, sizeof(struct rtattr) + addr_len, NLMSG_ALIGNTO));
    if (!rta)
    {
        SWSS_LOG_ERROR("Netlink rtattr (IP) failed for '%s'", ip.to_string().c_str());
        nlmsg_free(msg);
        return false;
    }

    rta->rta_type = NDA_DST;
    rta->rta_len = static_cast<short>(RTA_LENGTH(addr_len));

    nd_msg->ndm_type = RTN_UNICAST;
    auto ip_addr = ip.getIp();

    if (ip.isV4())
    {
        nd_msg->ndm_family = AF_INET;
        memcpy(RTA_DATA(rta), &ip_addr.ip_addr.ipv4_addr, addr_len);
    }
    else
    {
        nd_msg->ndm_family = AF_INET6;
        memcpy(RTA_DATA(rta), &ip_addr.ip_addr.ipv6_addr, addr_len);
    }

    return send_message(m_nl_sock, msg);
}

bool NbrMgr::setFailedNeighborIncomplete(const string& alias, const IpAddress& ip)
{
    SWSS_LOG_ENTER();

    struct nl_msg *msg = nlmsg_alloc();
    if (!msg)
    {
        SWSS_LOG_ERROR("Netlink message alloc failed for '%s'", ip.to_string().c_str());
        return false;
    }

    auto flags = (NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE);
    struct nlmsghdr *hdr = nlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, RTM_NEWNEIGH, 0, flags);
    if (!hdr)
    {
        SWSS_LOG_ERROR("Netlink message header alloc failed for '%s'", ip.to_string().c_str());
        nlmsg_free(msg);
        return false;
    }

    struct ndmsg *nd_msg = static_cast<struct ndmsg *>(
        nlmsg_reserve(msg, sizeof(struct ndmsg), NLMSG_ALIGNTO));
    if (!nd_msg)
    {
        SWSS_LOG_ERROR("Netlink ndmsg reserve failed for '%s'", ip.to_string().c_str());
        nlmsg_free(msg);
        return false;
    }

    memset(nd_msg, 0, sizeof(struct ndmsg));
    nd_msg->ndm_ifindex = static_cast<int>(if_nametoindex(alias.c_str()));
    if (nd_msg->ndm_ifindex == 0)
    {
        SWSS_LOG_ERROR("Interface '%s' does not exist for failed neighbor '%s'",
                       alias.c_str(), ip.to_string().c_str());
        nlmsg_free(msg);
        return false;
    }

    auto ipAddr = ip.getIp();
    auto addrLen = sizeof(struct in6_addr);
    struct rtattr *rta = static_cast<struct rtattr *>(
        nlmsg_reserve(msg, sizeof(struct rtattr) + addrLen, NLMSG_ALIGNTO));
    if (!rta)
    {
        SWSS_LOG_ERROR("Netlink rtattr (IP) failed for '%s'", ip.to_string().c_str());
        nlmsg_free(msg);
        return false;
    }

    rta->rta_type = NDA_DST;
    rta->rta_len = static_cast<short>(RTA_LENGTH(addrLen));
    memcpy(RTA_DATA(rta), &ipAddr.ip_addr.ipv6_addr, addrLen);

    nd_msg->ndm_family = AF_INET6;
    nd_msg->ndm_type = RTN_UNICAST;
    nd_msg->ndm_state = NUD_INCOMPLETE;

    return send_message(m_nl_sock, msg);
}

bool NbrMgr::sendNeighborSolicitation(const string& alias, const IpAddress& ip)
{
    string command = string(NDISC6_CMD) + " -q -r 1 -w 0 " +
                     shellquote(ip.to_string()) + " " + shellquote(alias);
    string output;
    int32_t result = swss::exec(command, output);
    if (result == 0 || result == NDISC6_NO_RESPONSE)
    {
        return true;
    }

    SWSS_LOG_WARN("Failed to execute neighbor solicitation for '%s' on '%s', error: %d, output: %s",
                  ip.to_string().c_str(), alias.c_str(), result, output.c_str());
    return false;
}

void NbrMgr::processKernelFailedNeighbor(const string& key, const string& tableSeparator)
{
    try
    {
        if (key.find(tableSeparator) == string::npos)
        {
            SWSS_LOG_ERROR("Invalid failed kernel neighbor entry '%s'", key.c_str());
            return;
        }

        vector<string> parsedKeys = parseAliasIp(key, tableSeparator.c_str());
        string alias(parsedKeys[0]);
        IpAddress ip(parsedKeys[1]);

        if (alias.empty())
        {
            SWSS_LOG_ERROR("Invalid empty interface in failed kernel neighbor entry '%s'", key.c_str());
            return;
        }

        if (ip.isV4())
        {
            SWSS_LOG_ERROR("Ignoring non-IPv6 failed kernel neighbor '%s'", key.c_str());
            return;
        }

        if (!setFailedNeighborIncomplete(alias, ip))
        {
            SWSS_LOG_ERROR("Failed to move kernel neighbor '%s' to INCOMPLETE", key.c_str());
            return;
        }

        if (!sendNeighborSolicitation(alias, ip))
        {
            SWSS_LOG_INFO("Moved kernel neighbor '%s' to INCOMPLETE but failed to execute ndisc6",
                          key.c_str());
            return;
        }

        SWSS_LOG_INFO("Moved kernel neighbor '%s' to INCOMPLETE and sent one NS", key.c_str());
    }
    catch (const std::invalid_argument& e)
    {
        SWSS_LOG_ERROR("Failed to process kernel neighbor '%s': %s", key.c_str(), e.what());
    }
}

/**
 * Parse APPL_DB neighbors resolve table.
 *
 * @param [app_db_nbr_tbl_key], key from APPL_DB - APP_NEIGH_RESOLVE_TABLE_NAME
 * @param [delimiter], APPL_DB delimiter ":"
 *
 * @return the string vector which contain the VLAN alias and IP address
 */
vector<string> NbrMgr::parseAliasIp(const string &app_db_nbr_tbl_key, const char *delimiter)
{
    vector<string> ret;
    size_t found = app_db_nbr_tbl_key.find(delimiter);
    string alias = app_db_nbr_tbl_key.substr(0, found);
    string ip_address = app_db_nbr_tbl_key.substr(found + 1, app_db_nbr_tbl_key.size() - 1);

    ret.push_back(alias);
    ret.push_back(ip_address);

    return ret;
}

void NbrMgr::reconcileNeighResolveTable(DBConnector *appDb)
{
    SWSS_LOG_ENTER();

    Table neighResolveTable(appDb, APP_NEIGH_RESOLVE_TABLE_NAME);
    vector<string> keys;
    neighResolveTable.getKeys(keys);

    if (keys.empty())
    {
        SWSS_LOG_INFO("No pending entries in NEIGH_RESOLVE_TABLE");
        return;
    }

    SWSS_LOG_NOTICE("Reconciling %zu pending entries in NEIGH_RESOLVE_TABLE", keys.size());

    string tableSeparator = neighResolveTable.getTableNameSeparator();

    for (const auto &key : keys)
    {
        try
        {
            if (key.find(tableSeparator) == string::npos)
            {
                SWSS_LOG_ERROR("Failed to parse NEIGH_RESOLVE_TABLE key '%s'", key.c_str());
                continue;
            }

            vector<string> parsedKeys = parseAliasIp(key, tableSeparator.c_str());

            MacAddress mac;
            IpAddress ip(parsedKeys[1]);
            string alias(parsedKeys[0]);

            if (!setNeighbor(alias, ip, mac))
            {
                SWSS_LOG_WARN("Neigh entry resolve failed for '%s' during reconciliation", key.c_str());
            }
            else
            {
                SWSS_LOG_INFO("Reconciled NEIGH_RESOLVE entry '%s'", key.c_str());
            }
        }
        catch (const std::exception &e)
        {
            SWSS_LOG_ERROR("Exception during reconciliation of NEIGH_RESOLVE_TABLE key '%s': %s",
                           key.c_str(), e.what());
            continue;
        }
    }
}

void NbrMgr::doResolveNeighTask(Consumer &consumer)
{
    SWSS_LOG_ENTER();

    auto it = consumer.m_toSync.begin();
    while (it != consumer.m_toSync.end())
    {
        KeyOpFieldsValuesTuple    t = it->second;
        if (kfvOp(t) == DEL_COMMAND)
        {
            SWSS_LOG_INFO("Received DEL operation for %s, skipping", kfvKey(t).c_str());
            it = consumer.m_toSync.erase(it);
            continue;
        }

        vector<string>            keys = parseAliasIp(kfvKey(t), consumer.getConsumerTable()->getTableNameSeparator().c_str());

        MacAddress                mac;
        IpAddress                 ip(keys[1]);
        string                    alias(keys[0]);

        if (!setNeighbor(alias, ip, mac))
        {
            SWSS_LOG_ERROR("Neigh entry resolve failed for '%s'", kfvKey(t).c_str());
        }
        it = consumer.m_toSync.erase(it);
    }
}

void NbrMgr::doKernelFailedNeighTask(Consumer& consumer)
{
    const string tableSeparator = consumer.getConsumerTable()->getTableNameSeparator();
    auto it = consumer.m_toSync.begin();
    while (it != consumer.m_toSync.end())
    {
        KeyOpFieldsValuesTuple t = it->second;
        if (kfvOp(t) == SET_COMMAND)
        {
            processKernelFailedNeighbor(kfvKey(t), tableSeparator);
        }

        it = consumer.m_toSync.erase(it);
    }
}

void NbrMgr::doSetNeighTask(Consumer &consumer)
{
    SWSS_LOG_ENTER();

    auto it = consumer.m_toSync.begin();
    while (it != consumer.m_toSync.end())
    {
        KeyOpFieldsValuesTuple t = it->second;
        vector<string> keys = tokenize(kfvKey(t), config_db_key_delimiter);
        const vector<FieldValueTuple>& data = kfvFieldsValues(t);

        string alias(keys[0]);
        IpAddress ip(keys[1]);
        string op = kfvOp(t);
        MacAddress mac;
        bool invalid_mac = false;

        for (auto idx : data)
        {
            const auto &field = fvField(idx);
            const auto &value = fvValue(idx);
            if (field == "neigh")
            {
                try
                {
                    mac = value;
                }
                catch (const std::invalid_argument& e)
                {
                    SWSS_LOG_ERROR("Invalid Mac addr '%s' for '%s'", value.c_str(), kfvKey(t).c_str());
                    invalid_mac = true;
                    break;
                }
            }
        }

        if (invalid_mac)
        {
            it = consumer.m_toSync.erase(it);
            continue;
        }

        if (op == SET_COMMAND)
        {
            if (!isIntfStateOk(alias))
            {
                holdNeighEntry(kfvKey(t), "interface is not ready");
                it++;
                continue;
            }

            if (!isSubnetConfigured(alias, ip))
            {
                holdNeighEntry(kfvKey(t), "no subnet-matching IP is effective on the interface");
                it++;
                continue;
            }

            if (!setNeighbor(alias, ip, mac))
            {
                SWSS_LOG_ERROR("Neigh entry add failed for '%s'", kfvKey(t).c_str());
            }
            else
            {
                SWSS_LOG_NOTICE("Neigh entry added for '%s'", kfvKey(t).c_str());
            }

            m_holdReason.erase(kfvKey(t));
        }
        else if (op == DEL_COMMAND)
        {
            /* Remove the neighbor from the kernel; the removal propagates to
             * APPL_DB and the ASIC via neighsyncd/NeighOrch. If the interface
             * is gone the kernel has already flushed its neighbors, so there
             * is nothing left to withdraw here. */
            if (isIntfStateOk(alias))
            {
                if (!delNeighbor(alias, ip))
                {
                    SWSS_LOG_ERROR("Neigh entry delete failed for '%s'", kfvKey(t).c_str());
                }
                else
                {
                    SWSS_LOG_NOTICE("Neigh entry deleted for '%s'", kfvKey(t).c_str());
                }
            }
            else
            {
                SWSS_LOG_INFO("Interface '%s' is not present, nothing to delete for '%s'",
                              alias.c_str(), kfvKey(t).c_str());
            }

            m_holdReason.erase(kfvKey(t));
        }
        else
        {
            SWSS_LOG_ERROR("Unknown operation: '%s'", op.c_str());
        }

        it = consumer.m_toSync.erase(it);
    }
}

void NbrMgr::doTask(Consumer &consumer)
{
    string table_name = consumer.getTableName();

    if (table_name == CFG_NEIGH_TABLE_NAME)
    {
        doSetNeighTask(consumer);
    } else if (table_name == APP_NEIGH_RESOLVE_TABLE_NAME)
    {
        doResolveNeighTask(consumer);
    } else if (table_name == APP_NEIGH_FAILED_TABLE_NAME)
    {
        doKernelFailedNeighTask(consumer);
    } else if(table_name == STATE_SYSTEM_NEIGH_TABLE_NAME)
    {
        doStateSystemNeighTask(consumer);
    } else if (table_name == STATE_INTERFACE_TABLE_NAME)
    {
        doStateIntfTableTask(consumer);
    } else if (table_name == STATE_PORT_TABLE_NAME || table_name == STATE_LAG_TABLE_NAME)
    {
        doStatePortTableTask(consumer);
    }
    else
    {
        SWSS_LOG_ERROR("Unknown REDIS table %s ", table_name.c_str());
    }
}

/*
 * Port/LAG link state notifications drive the static neighbor replay: ports
 * publish the kernel link state as netdev_oper_status, LAGs as oper_status
 * (same convention as IntfMgr::doPortTableTask). Only link-up events act:
 * on link-down the kernel has already flushed the neighbors of the netdev.
 */
void NbrMgr::doStatePortTableTask(Consumer &consumer)
{
    auto it = consumer.m_toSync.begin();
    while (it != consumer.m_toSync.end())
    {
        KeyOpFieldsValuesTuple t = it->second;
        string key = kfvKey(t);
        string op = kfvOp(t);

        if (op == SET_COMMAND)
        {
            for (auto idx : kfvFieldsValues(t))
            {
                const auto &field = fvField(idx);
                const auto &value = fvValue(idx);

                if ((field == "netdev_oper_status" || field == "oper_status") && value == "up")
                {
                    replayStaticNeighbors(key);
                    break;
                }
            }
        }

        it = consumer.m_toSync.erase(it);
    }
}

/*
 * Replay the statically configured neighbors of an interface that just came
 * back up (the interface itself and its host sub-interfaces). The kernel
 * flushes all neighbor entries (including NUD_PERMANENT) when the netdev goes
 * down, so after the link returns the static entries have to be programmed
 * into the kernel again; the ASIC side follows through the regular
 * neighsyncd -> NeighOrch path.
 */
void NbrMgr::replayStaticNeighbors(const string &portName)
{
    vector<string> neighKeys;
    m_cfgNeighTable.getKeys(neighKeys);

    for (const auto &nk : neighKeys)
    {
        auto pos = nk.find(config_db_key_delimiter);
        if (pos == string::npos)
        {
            continue;
        }

        string alias = nk.substr(0, pos);
        if (alias != portName)
        {
            /* host sub-interfaces: Ethernet9, Ethernet9.100, Po0004.100 ... */
            if (alias.size() <= portName.size() ||
                alias.compare(0, portName.size(), portName) != 0 ||
                alias[portName.size()] != '.')
            {
                continue;
            }
        }

        IpAddress ip;
        try
        {
            ip = IpAddress(nk.substr(pos + 1));
        }
        catch (const std::invalid_argument& e)
        {
            continue;
        }

        string mac_str;
        if (!m_cfgNeighTable.hget(nk, "neigh", mac_str) || mac_str.empty())
        {
            continue;
        }

        MacAddress mac;
        try
        {
            mac = MacAddress(mac_str);
        }
        catch (const std::invalid_argument& e)
        {
            SWSS_LOG_ERROR("Invalid mac '%s' for static neighbor '%s'", mac_str.c_str(), nk.c_str());
            continue;
        }

        if (!isIntfStateOk(alias) || !isSubnetConfigured(alias, ip))
        {
            continue;
        }

        if (setNeighbor(alias, ip, mac))
        {
            SWSS_LOG_NOTICE("Replayed static neighbor '%s' after %s came up", nk.c_str(), portName.c_str());
        }
        else
        {
            SWSS_LOG_ERROR("Failed to replay static neighbor '%s' after %s came up", nk.c_str(), portName.c_str());
        }
    }
}

/*
 * Interface IP change driven reconciliation for static neighbors.
 *
 * intfmgrd writes STATE_DB INTERFACE_TABLE entries when the interface
 * becomes ready ("alias") and when an IP prefix becomes effective
 * ("alias|ip_prefix"), and removes them on unbind/address removal. On
 * every change re-validate the static neighbors configured on the
 * affected interface: re-apply entries whose gate now passes and
 * withdraw entries that lost their subnet support. CONFIG_DB NEIGH is
 * the source of truth: an entry removed from it is neither re-applied
 * nor withdrawn by this task.
 */
void NbrMgr::doStateIntfTableTask(Consumer &consumer)
{
    /*
     * One doTask round may carry many STATE_DB INTERFACE_TABLE events (the
     * initial dump, or one SET per prefix when several IPs move at once);
     * every matching event would otherwise re-apply the same static neighbor.
     * Deduplicate within the round: each static entry is re-applied at most
     * once per batch. Cross-batch repeats (e.g. interface IP change plus a
     * port link-up event) are harmless: the REPLACE is idempotent in the
     * kernel and NeighOrch skips duplicate MAC updates.
     */
    std::set<std::string> handled;

    auto it = consumer.m_toSync.begin();
    while (it != consumer.m_toSync.end())
    {
        KeyOpFieldsValuesTuple t = it->second;
        string key = kfvKey(t);
        string op = kfvOp(t);

        vector<string> keys = tokenize(key, state_db_key_delimiter);
        if (keys.empty())
        {
            SWSS_LOG_ERROR("Failed to parse state key '%s'", key.c_str());
            it = consumer.m_toSync.erase(it);
            continue;
        }
        const string &alias = keys[0];

        vector<string> neighKeys;
        m_cfgNeighTable.getKeys(neighKeys);

        string neighPrefix = alias + config_db_key_delimiter;

        for (const auto &nk : neighKeys)
        {
            if (nk.size() <= neighPrefix.size() ||
                nk.compare(0, neighPrefix.size(), neighPrefix) != 0)
            {
                continue;
            }

            if (!handled.insert(nk).second)
            {
                continue;
            }

            IpAddress ip;
            try
            {
                ip = IpAddress(nk.substr(neighPrefix.size()));
            }
            catch (const std::invalid_argument& e)
            {
                continue;
            }

            if (op == SET_COMMAND)
            {
                if (!isIntfStateOk(alias) || !isSubnetConfigured(alias, ip))
                {
                    continue;
                }

                string mac_str;
                if (!m_cfgNeighTable.hget(nk, "neigh", mac_str) || mac_str.empty())
                {
                    continue;
                }

                MacAddress mac;
                try
                {
                    mac = MacAddress(mac_str);
                }
                catch (const std::invalid_argument& e)
                {
                    SWSS_LOG_ERROR("Invalid mac '%s' for static neighbor '%s'", mac_str.c_str(), nk.c_str());
                    continue;
                }

                if (setNeighbor(alias, ip, mac))
                {
                    m_holdReason.erase(nk);
                    SWSS_LOG_NOTICE("Re-applied static neighbor '%s' after interface state change", nk.c_str());
                }
                else
                {
                    SWSS_LOG_ERROR("Failed to re-apply static neighbor '%s' after interface state change", nk.c_str());
                }
            }
            else if (op == DEL_COMMAND)
            {
                if (isIntfStateOk(alias) && isSubnetConfigured(alias, ip))
                {
                    /* Another effective prefix on this interface still backs the neighbor */
                    continue;
                }

                if (delNeighbor(alias, ip))
                {
                    SWSS_LOG_NOTICE("Withdrew static neighbor '%s': subnet support on the interface is gone", nk.c_str());
                }
                else
                {
                    /* A neighbor that was never programmed (or an interface
                     * already removed) makes the kernel reply with an error
                     * or ENOENT; both are harmless for a withdrawal. */
                    SWSS_LOG_DEBUG("Withdraw of static neighbor '%s' had nothing to remove", nk.c_str());
                }
            }
        }

        it = consumer.m_toSync.erase(it);
    }
}

void NbrMgr::doStateSystemNeighTask(Consumer &consumer)
{
    SWSS_LOG_ENTER();

    //Get the name of the device on which the neigh and route are
    //going to be programmed.
    string nbr_odev;
    string ibif_type;
    if(!getVoqInbandInterfaceName(nbr_odev, ibif_type))
    {
        //The inband interface is not available yet
        return;
    }

    auto it = consumer.m_toSync.begin();
    while (it != consumer.m_toSync.end())
    {
        KeyOpFieldsValuesTuple t = it->second;
        string key = kfvKey(t);
        string op = kfvOp(t);

        size_t found = key.find_last_of(state_db_key_delimiter);
        if (found == string::npos)
        {
            SWSS_LOG_ERROR("Failed to parse key %s", key.c_str());
            it = consumer.m_toSync.erase(it);
            continue;
        }

        IpAddress ip_address(key.substr(found+1));
        if (op == SET_COMMAND)
        {
            MacAddress mac_address;
            for (auto i = kfvFieldsValues(t).begin();
                 i  != kfvFieldsValues(t).end(); i++)
            {
                if (fvField(*i) == "neigh")
                    mac_address = MacAddress(fvValue(*i));
            }

            if (ibif_type == "port" && !isIntfOperUp(nbr_odev))
            {
                SWSS_LOG_DEBUG("Device %s is not oper up, skipping system neigh %s'", nbr_odev.c_str(), kfvKey(t).c_str());
                it++;
                continue;
            }

            if (!addKernelNeigh(nbr_odev, ip_address, mac_address))
            {
                SWSS_LOG_INFO("Neigh entry add on dev %s failed for '%s'", nbr_odev.c_str(), kfvKey(t).c_str());
                // Delete neigh to take care of deletion of exiting nbr for mac change. This makes sure that
                // re-try will be successful and route addtion (below) will be attempted and be successful
                delKernelNeigh(nbr_odev, ip_address);
                it++;
                continue;
            }
            else
            {
                SWSS_LOG_NOTICE("Neigh entry added on dev %s for '%s'", nbr_odev.c_str(), kfvKey(t).c_str());
            }

            if (!addKernelRoute(nbr_odev, ip_address))
            {
                SWSS_LOG_INFO("Route entry add on dev %s failed for '%s'", nbr_odev.c_str(), kfvKey(t).c_str());
                delKernelNeigh(nbr_odev, ip_address);
                // Delete route to take care of deletion of exiting route of nbr for mac change.
                delKernelRoute(ip_address);
                it++;
                continue;
            }
            else
            {
                SWSS_LOG_NOTICE("Route entry added on dev %s for '%s'", nbr_odev.c_str(), kfvKey(t).c_str());
            }
            SWSS_LOG_NOTICE("Added voq neighbor %s to kernel", kfvKey(t).c_str());
        }
        else if (op == DEL_COMMAND)
        {
            if (!delKernelRoute(ip_address))
            {
                SWSS_LOG_ERROR("Route entry on dev %s delete failed for '%s'", nbr_odev.c_str(), kfvKey(t).c_str());
            }
            else
            {
                SWSS_LOG_NOTICE("Route entry on dev %s deleted for '%s'", nbr_odev.c_str(), kfvKey(t).c_str());
            }

            if (!delKernelNeigh(nbr_odev, ip_address))
            {
                SWSS_LOG_ERROR("Neigh entry on dev %s delete failed for '%s'", nbr_odev.c_str(), kfvKey(t).c_str());
            }
            else
            {
                SWSS_LOG_NOTICE("Neigh entry on dev %s deleted for '%s'", nbr_odev.c_str(), kfvKey(t).c_str());
            }
            SWSS_LOG_DEBUG("Deleted voq neighbor %s from kernel", kfvKey(t).c_str());
        }

        it = consumer.m_toSync.erase(it);
    }
}

bool NbrMgr::isIntfOperUp(const string &alias)
{
    string oper;

    if (m_statePortTable.hget(alias, "netdev_oper_status", oper))
    {
        if (oper == "up")
        {
            SWSS_LOG_DEBUG("NetDev %s is oper up", alias.c_str());
            return true;
        }
    }

    return false;
}

bool NbrMgr::getVoqInbandInterfaceName(string &ibif, string &type)
{
    vector<string> keys;
    m_cfgVoqInbandInterfaceTable->getKeys(keys);

    if (keys.empty())
    {
        SWSS_LOG_NOTICE("Voq Inband interface is not configured!");
        return false;
    }

    // key:"alias" = inband interface name

    vector<string> if_keys = tokenize(keys[0], config_db_key_delimiter);

    ibif = if_keys[0];

    // Get the type of the inband interface

    if (!m_cfgVoqInbandInterfaceTable->hget(ibif, "inband_type", type))
    {
        SWSS_LOG_ERROR("Getting Voq Inband interface type failed for %s", ibif.c_str());
        return false;
    }

    return true;
}

bool NbrMgr::addKernelRoute(string odev, IpAddress ip_addr)
{
    string cmd, res;

    SWSS_LOG_ENTER();

    string ip_str = ip_addr.to_string();

    if(ip_addr.isV4())
    {
        cmd = string("") + IP_CMD + " route add " + ip_str + "/32 dev " + odev;
        SWSS_LOG_NOTICE("IPv4 Route Add cmd: %s",cmd.c_str());
    }
    else
    {
        // In voq system, We need the static route to the remote neighbor and connected
        // route to have the same metric to enable BGP to choose paths from routes learned
        // via eBGP and iBGP over the internal inband port be part of same ecmp group.
        // For v4 both the metrics (connected and static) are default 0 so we do not need
        // to set the metric explicitly.
        cmd = string("") + IP_CMD + " -6 route add " + ip_str + "/128 dev " + odev + " metric 256";
        SWSS_LOG_NOTICE("IPv6 Route Add cmd: %s",cmd.c_str());
    }

    int32_t ret = swss::exec(cmd, res);

    if(ret)
    {
        /* This failure the caller expects is due to mac move */
        SWSS_LOG_INFO("Failed to add route for %s, error: %d", ip_str.c_str(), ret);
        return false;
    }

    SWSS_LOG_INFO("Added route for %s on device %s", ip_str.c_str(), odev.c_str());
    return true;
}

bool NbrMgr::delKernelRoute(IpAddress ip_addr)
{
    string cmd, res;

    SWSS_LOG_ENTER();

    string ip_str = ip_addr.to_string();

    if(ip_addr.isV4())
    {
        cmd = string("") + IP_CMD + " route del " + ip_str + "/32";
        SWSS_LOG_NOTICE("IPv4 Route Del cmd: %s",cmd.c_str());
    }
    else
    {
        cmd = string("") + IP_CMD + " -6 route del " + ip_str + "/128";
        SWSS_LOG_NOTICE("IPv6 Route Del cmd: %s",cmd.c_str());
    }

    int32_t ret = swss::exec(cmd, res);

    if(ret)
    {
        /* Just log error and return */
        SWSS_LOG_ERROR("Failed to delete route for %s, error: %d", ip_str.c_str(), ret);
        return false;
    }

    SWSS_LOG_INFO("Deleted route for %s", ip_str.c_str());
    return true;
}

bool NbrMgr::addKernelNeigh(string odev, IpAddress ip_addr, MacAddress mac_addr)
{
    SWSS_LOG_ENTER();

    string cmd, res;
    string ip_str = ip_addr.to_string();
    string mac_str = mac_addr.to_string();

    if(ip_addr.isV4())
    {
        cmd = string("") + IP_CMD + " neigh add " + ip_str + " lladdr " + mac_str + " dev " + odev;
        SWSS_LOG_NOTICE("IPv4 Nbr Add cmd: %s",cmd.c_str());
    }
    else
    {
        cmd = string("") + IP_CMD + " -6 neigh add " + ip_str + " lladdr " + mac_str + " dev " + odev;
        SWSS_LOG_NOTICE("IPv6 Nbr Add cmd: %s",cmd.c_str());
    }

    int32_t ret = swss::exec(cmd, res);

    if(ret)
    {
        /* This failure the caller expects is due to mac move */
        SWSS_LOG_INFO("Failed to add Nbr for %s, error: %d", ip_str.c_str(), ret);
        return false;
    }

    SWSS_LOG_INFO("Added Nbr for %s on interface %s", ip_str.c_str(), odev.c_str());
    return true;
}

bool NbrMgr::delKernelNeigh(string odev, IpAddress ip_addr)
{
    string cmd, res;

    SWSS_LOG_ENTER();

    string ip_str = ip_addr.to_string();

    if(ip_addr.isV4())
    {
        cmd = string("") + IP_CMD + " neigh del " + ip_str + " dev " + odev;
        SWSS_LOG_NOTICE("IPv4 Nbr Del cmd: %s",cmd.c_str());
    }
    else
    {
        cmd = string("") + IP_CMD + " -6 neigh del " + ip_str + " dev " + odev;
        SWSS_LOG_NOTICE("IPv6 Nbr Del cmd: %s",cmd.c_str());
    }

    int32_t ret = swss::exec(cmd, res);

    if(ret)
    {
        /* Just log error and return */
        SWSS_LOG_ERROR("Failed to delete Nbr for %s, error: %d", ip_str.c_str(), ret);
        return false;
    }

    SWSS_LOG_INFO("Deleted Nbr for %s on interface %s", ip_str.c_str(), odev.c_str());
    return true;
}
