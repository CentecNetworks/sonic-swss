//------------------------------------------------------------------------------
// arp2host.cpp -- ARP2HOST daemon implementation
//------------------------------------------------------------------------------

#include "arp2host.h"

#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <sstream>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "cfgmgr/shellcmd.h"
#include "exec.h"
#include "logger.h"

using namespace std;
using namespace swss;

Arp2Host::Arp2Host()
{
    m_stateDb = make_unique<DBConnector>("STATE_DB", 0);
    m_configDb = make_unique<DBConnector>("CONFIG_DB", 0);

    m_stateNeighTable = make_unique<Table>(m_stateDb.get(), STATE_NEIGH_TABLE_NAME);
    m_stateFdbTable = make_unique<Table>(m_stateDb.get(), STATE_FDB_TABLE_NAME);

    m_neighSubscriber = make_unique<SubscriberStateTable>(
        m_stateDb.get(), STATE_NEIGH_TABLE_NAME,
        TableConsumable::DEFAULT_POP_BATCH_SIZE, 0);
    m_fdbSubscriber = make_unique<SubscriberStateTable>(
        m_stateDb.get(), STATE_FDB_TABLE_NAME,
        TableConsumable::DEFAULT_POP_BATCH_SIZE, 0);
    m_interfaceSubscriber = make_unique<SubscriberStateTable>(
        m_configDb.get(), CFG_INTF_TABLE_NAME,
        TableConsumable::DEFAULT_POP_BATCH_SIZE, 0);
    m_portchannelInterfaceSubscriber = make_unique<SubscriberStateTable>(
        m_configDb.get(), CFG_LAG_INTF_TABLE_NAME,
        TableConsumable::DEFAULT_POP_BATCH_SIZE, 0);
    m_vlanInterfaceSubscriber = make_unique<SubscriberStateTable>(
        m_configDb.get(), CFG_VLAN_INTF_TABLE_NAME,
        TableConsumable::DEFAULT_POP_BATCH_SIZE, 0);

    timespec interval;
    interval.tv_sec = 0;
    interval.tv_nsec = ARP2HOST_MERGE_WINDOW_MS * 1000000L;
    m_mergeWindowTimer = make_unique<SelectableTimer>(interval);

    // Initial CONFIG_DB snapshot -> enabled interface set
    const char *tables[] = {
        CFG_INTF_TABLE_NAME,
        CFG_LAG_INTF_TABLE_NAME,
        CFG_VLAN_INTF_TABLE_NAME,
    };
    for (const char *tblName : tables)
    {
        try
        {
            Table tbl(m_configDb.get(), tblName);
            vector<string> keys;
            tbl.getKeys(keys);
            for (const string &key : keys)
            {
                // Skip IP-prefix rows (INTERFACE|<ifname>|<ip>/<len>)
                if (key.find('|') != string::npos)
                {
                    continue;
                }
                string val;
                if (tbl.hget(key, ARP2HOST_CONFIG_FIELD, val) &&
                    val == ARP2HOST_FIELD_ENABLE)
                {
                    m_enabledInterfaces.insert(key);
                }
            }
        }
        catch (const exception &e)
        {
            SWSS_LOG_WARN("ARP2HOST: failed to read %s snapshot: %s",
                          tblName, e.what());
        }
    }

    SWSS_LOG_INFO("ARP2HOST: initialized with %zu enabled interface(s)",
                  m_enabledInterfaces.size());
}

Arp2Host::~Arp2Host() = default;

void Arp2Host::shutdown()
{
    m_mergeWindowTimer.reset();
    m_vlanInterfaceSubscriber.reset();
    m_portchannelInterfaceSubscriber.reset();
    m_interfaceSubscriber.reset();
    m_fdbSubscriber.reset();
    m_neighSubscriber.reset();
    m_stateFdbTable.reset();
    m_stateNeighTable.reset();
    m_configDb.reset();
    m_stateDb.reset();
}

void Arp2Host::getSelectables(vector<Selectable *> &selectables)
{
    selectables.push_back(m_neighSubscriber.get());
    selectables.push_back(m_fdbSubscriber.get());
    selectables.push_back(m_interfaceSubscriber.get());
    selectables.push_back(m_portchannelInterfaceSubscriber.get());
    selectables.push_back(m_vlanInterfaceSubscriber.get());
    selectables.push_back(m_mergeWindowTimer.get());
}

void Arp2Host::onSelectableEvent(Selectable *selectable)
{
    deque<KeyOpFieldsValuesTuple> entries;

    if (selectable == m_mergeWindowTimer.get())
    {
        // timerfd already drained by Select::readData(); do not read again
        m_mergeWindowTimer->stop();
        flushMergeWindow();
        return;
    }
    if (selectable == m_neighSubscriber.get())
    {
        m_neighSubscriber->pops(entries);
        processNeighEntries(entries);
        return;
    }
    if (selectable == m_fdbSubscriber.get())
    {
        m_fdbSubscriber->pops(entries);
        processFdbEntries(entries);
        return;
    }
    if (selectable == m_interfaceSubscriber.get())
    {
        m_interfaceSubscriber->pops(entries);
        processInterfaceEntries(CFG_INTF_TABLE_NAME, entries);
        return;
    }
    if (selectable == m_portchannelInterfaceSubscriber.get())
    {
        m_portchannelInterfaceSubscriber->pops(entries);
        processInterfaceEntries(CFG_LAG_INTF_TABLE_NAME, entries);
        return;
    }
    if (selectable == m_vlanInterfaceSubscriber.get())
    {
        m_vlanInterfaceSubscriber->pops(entries);
        processInterfaceEntries(CFG_VLAN_INTF_TABLE_NAME, entries);
        return;
    }
}

void Arp2Host::buildStartupSnapshot()
{
    deque<KeyOpFieldsValuesTuple> entries;

    auto drainInterface = [&](SubscriberStateTable *sub, const string &table) {
        while (true)
        {
            entries.clear();
            sub->pops(entries);
            if (entries.empty())
            {
                break;
            }
            processInterfaceEntries(table, entries);
        }
    };
    drainInterface(m_interfaceSubscriber.get(), CFG_INTF_TABLE_NAME);
    drainInterface(m_portchannelInterfaceSubscriber.get(), CFG_LAG_INTF_TABLE_NAME);
    drainInterface(m_vlanInterfaceSubscriber.get(), CFG_VLAN_INTF_TABLE_NAME);

    // STATE_DB NEIGH_TABLE startup snapshot -> SET events
    while (true)
    {
        entries.clear();
        m_neighSubscriber->pops(entries);
        if (entries.empty())
        {
            break;
        }
        processNeighEntries(entries);
    }

    // STATE_DB FDB_TABLE startup snapshot -> pending re-evaluation
    while (true)
    {
        entries.clear();
        m_fdbSubscriber->pops(entries);
        if (entries.empty())
        {
            break;
        }
        processFdbEntries(entries);
    }

    if (m_mergeWindowTimer)
    {
        m_mergeWindowTimer->stop();
    }
    flushMergeWindow();

    SWSS_LOG_INFO("ARP2HOST: startup snapshot done, %zu expected route(s), "
                  "%zu pending entry(ies)",
                  m_expectedRoutes.size(), m_fdbPending.size());
}

void Arp2Host::fullCleanup()
{
    m_pendingOps.clear();
    if (m_mergeWindowTimer)
    {
        m_mergeWindowTimer->stop();
    }

    // Primary path: flush table 200 proto 200 (netlink result is final)
    if (routeFlush())
    {
        m_expectedRoutes.clear();
        SWSS_LOG_INFO("ARP2HOST: full cleanup finished");
        return;
    }

    // Fallback: delete the expected-set routes one by one (the ledger of
    // what this process published); del without proto as the last resort
    SWSS_LOG_WARN("ARP2HOST: flush failed, deleting %zu expected route(s) "
                  "one by one", m_expectedRoutes.size());
    for (const auto &kv : m_expectedRoutes)
    {
        if (routeDel(kv.first, kv.second))
        {
            continue;
        }
        routeDelWithoutProto(kv.first, kv.second);
    }
    m_expectedRoutes.clear();
    SWSS_LOG_INFO("ARP2HOST: full cleanup finished (fallback ladder)");
}

void Arp2Host::onNeighSet(const Arp2HostNeigh &neigh)
{
    if (!entryPrecheckEnabled(neigh.ifname))
    {
        SWSS_LOG_DEBUG("ARP2HOST: drop NEIGH SET for non-enabled interface %s",
                       neigh.ifname.c_str());
        return;
    }

    Arp2HostFilterResult r = passFilters(neigh);
    if (r == Arp2HostFilterResult::REJECT)
    {
        SWSS_LOG_DEBUG("ARP2HOST: NEIGH SET rejected by filter: %s on %s",
                       neigh.ip.c_str(), neigh.ifname.c_str());
        return;
    }
    if (r == Arp2HostFilterResult::WAIT_FDB)
    {
        // Drop any stale pending of this neighbor (e.g. with a previous MAC)
        pendingRemoveByNeighbor(neigh.ifname, neigh.ip);
        pendingAdd(neigh.ifname, neigh.mac, neigh.ifname, neigh.ip);
        SWSS_LOG_WARN("ARP2HOST: FDB not ready for %s on %s (mac %s), "
                      "recording pending",
                      neigh.ip.c_str(), neigh.ifname.c_str(), neigh.mac.c_str());
        return;
    }

    string prefix = neigh.ip + "/32";
    pendingRemoveByNeighbor(neigh.ifname, neigh.ip);

    auto it = m_expectedRoutes.find(prefix);
    if (it != m_expectedRoutes.end() && it->second == neigh.ifname)
    {
        // Already published: same prefix + same interface is a no-op
        SWSS_LOG_DEBUG("ARP2HOST: %s on %s already published", prefix.c_str(),
                       neigh.ifname.c_str());
        return;
    }

    Arp2HostRouteOp op;
    op.prefix = prefix;
    op.ifname = neigh.ifname;
    op.add = true;
    enqueueRouteOp(op);
}

void Arp2Host::onNeighDel(const Arp2HostNeigh &neigh)
{
    if (!entryPrecheckEnabled(neigh.ifname))
    {
        SWSS_LOG_DEBUG("ARP2HOST: drop NEIGH DEL for non-enabled interface %s",
                       neigh.ifname.c_str());
        return;
    }

    pendingRemoveByNeighbor(neigh.ifname, neigh.ip);

    string prefix = neigh.ip + "/32";
    if (!validatePrefixToken(prefix) || !validateIfnameToken(neigh.ifname))
    {
        SWSS_LOG_DEBUG("ARP2HOST: NEIGH DEL for invalid IPv4 neighbor %s on %s",
                       neigh.ip.c_str(), neigh.ifname.c_str());
        return;
    }

    // Del without the expected-set precondition (idempotent)
    Arp2HostRouteOp op;
    op.prefix = prefix;
    op.ifname = neigh.ifname;
    op.add = false;
    enqueueRouteOp(op);
}

void Arp2Host::onFdbEvent(const string &op, const string &vlan,
                          const string &mac, const string &type)
{
    if (op != "SET")
    {
        return;
    }
    // Interface-enable precheck
    if (!entryPrecheckEnabled(vlan))
    {
        return;
    }
    reevaluatePending(vlan, mac);
}

void Arp2Host::onInterfaceEvent(const string &table, const string &ifname,
                                const string &state)
{
    if (state == ARP2HOST_FIELD_ENABLE)
    {
        if (m_enabledInterfaces.insert(ifname).second)
        {
            SWSS_LOG_NOTICE("ARP2HOST: enabled on %s (%s)",
                            ifname.c_str(), table.c_str());
            convergeOnEnable(ifname);
        }
    }
    else
    {
        if (m_enabledInterfaces.erase(ifname))
        {
            SWSS_LOG_NOTICE("ARP2HOST: disabled on %s (%s)",
                            ifname.c_str(), table.c_str());
            convergeOnDisable(ifname);
        }
    }
}

void Arp2Host::processNeighEntries(deque<KeyOpFieldsValuesTuple> &entries)
{
    for (const auto &entry : entries)
    {
        const string key = kfvKey(entry);
        const string op = kfvOp(entry);
        size_t pos = key.find('|');
        if (pos == string::npos || pos == 0 || pos + 1 >= key.size())
        {
            SWSS_LOG_WARN("ARP2HOST: malformed NEIGH_TABLE key: %s", key.c_str());
            continue;
        }
        Arp2HostNeigh neigh;
        neigh.ifname = key.substr(0, pos);
        neigh.ip = key.substr(pos + 1);
        for (const auto &fv : kfvFieldsValues(entry))
        {
            if (fvField(fv) == ARP2HOST_NEIGH_FIELD)
            {
                neigh.mac = fvValue(fv);
            }
            else if (fvField(fv) == ARP2HOST_NEIGH_STATE_FIELD)
            {
                neigh.state = fvValue(fv);
            }
        }
        if (op == "SET")
        {
            onNeighSet(neigh);
        }
        else if (op == "DEL")
        {
            onNeighDel(neigh);
        }
    }
}

void Arp2Host::processFdbEntries(deque<KeyOpFieldsValuesTuple> &entries)
{
    for (const auto &entry : entries)
    {
        const string key = kfvKey(entry);
        const string op = kfvOp(entry);
        size_t pos = key.find(':');
        if (pos == string::npos || pos == 0 || pos + 1 >= key.size())
        {
            SWSS_LOG_WARN("ARP2HOST: malformed FDB_TABLE key: %s", key.c_str());
            continue;
        }
        string vlan = key.substr(0, pos);
        string mac = key.substr(pos + 1);
        string type;
        for (const auto &fv : kfvFieldsValues(entry))
        {
            if (fvField(fv) == ARP2HOST_FDB_TYPE_FIELD)
            {
                type = fvValue(fv);
            }
        }
        onFdbEvent(op, vlan, mac, type);
    }
}

void Arp2Host::processInterfaceEntries(const string &table,
                                       deque<KeyOpFieldsValuesTuple> &entries)
{
    for (const auto &entry : entries)
    {
        const string key = kfvKey(entry);
        const string op = kfvOp(entry);
        if (key.find('|') != string::npos)
        {
            // Skip IP-prefix rows
            continue;
        }
        string state = ARP2HOST_FIELD_DISABLE;
        if (op == "SET")
        {
            for (const auto &fv : kfvFieldsValues(entry))
            {
                if (fvField(fv) == ARP2HOST_CONFIG_FIELD)
                {
                    state = fvValue(fv);
                }
            }
        }
        else if (op != "DEL")
        {
            continue;
        }
        onInterfaceEvent(table, key, state);
    }
}

bool Arp2Host::entryPrecheckEnabled(const string &ifname)
{
    return interfaceEnabled(ifname);
}

Arp2HostFilterResult Arp2Host::passFilters(const Arp2HostNeigh &neigh)
{
    Arp2HostFilterResult r = isIpv4(neigh);
    if (r != Arp2HostFilterResult::PASS)
    {
        return r;
    }
    r = stateOk(neigh);
    if (r != Arp2HostFilterResult::PASS)
    {
        return r;
    }
    r = excludeInterface(neigh.ifname);
    if (r != Arp2HostFilterResult::PASS)
    {
        return r;
    }
    if (!interfaceEnabled(neigh.ifname))
    {
        return Arp2HostFilterResult::REJECT;
    }
    if (!validateIfnameToken(neigh.ifname))
    {
        SWSS_LOG_WARN("ARP2HOST: invalid interface token: %s", neigh.ifname.c_str());
        return Arp2HostFilterResult::REJECT;
    }
    string prefix = neigh.ip + "/32";
    if (!validatePrefixToken(prefix))
    {
        SWSS_LOG_WARN("ARP2HOST: invalid neighbor address token: %s",
                      neigh.ip.c_str());
        return Arp2HostFilterResult::REJECT;
    }
    r = excludeReservedAddress(neigh.ip);
    if (r != Arp2HostFilterResult::PASS)
    {
        return r;
    }
    Arp2HostVlanFdbResult fdb = vlanFdbCheck(neigh);
    if (fdb == Arp2HostVlanFdbResult::PASS)
    {
        return Arp2HostFilterResult::PASS;
    }
    if (fdb == Arp2HostVlanFdbResult::WAIT_FDB)
    {
        return Arp2HostFilterResult::WAIT_FDB;
    }
    return Arp2HostFilterResult::REJECT;
}

Arp2HostFilterResult Arp2Host::isIpv4(const Arp2HostNeigh &neigh) const
{
    struct in_addr addr;
    if (inet_pton(AF_INET, neigh.ip.c_str(), &addr) != 1)
    {
        return Arp2HostFilterResult::REJECT;
    }
    return Arp2HostFilterResult::PASS;
}

Arp2HostFilterResult Arp2Host::stateOk(const Arp2HostNeigh &neigh) const
{
    return neigh.state == ARP2HOST_NEIGH_STATE_OK ? Arp2HostFilterResult::PASS
                                                  : Arp2HostFilterResult::REJECT;
}

Arp2HostFilterResult Arp2Host::excludeInterface(const string &ifname) const
{
    if (ifname == "lo" || ifname == "eth0" || ifname == "docker0")
    {
        return Arp2HostFilterResult::REJECT;
    }
    if (!ifname.compare(0, strlen(INBAND_PREFIX), INBAND_PREFIX) ||
        !ifname.compare(0, strlen(VXLAN_PREFIX), VXLAN_PREFIX) ||
        !ifname.compare(0, strlen(VNET_PREFIX), VNET_PREFIX) ||
        !ifname.compare(0, strlen(BRVXLAN_PREFIX), BRVXLAN_PREFIX))
    {
        return Arp2HostFilterResult::REJECT;
    }
    return Arp2HostFilterResult::PASS;
}

bool Arp2Host::interfaceEnabled(const string &ifname) const
{
    return m_enabledInterfaces.find(ifname) != m_enabledInterfaces.end();
}

Arp2HostFilterResult Arp2Host::excludeReservedAddress(const string &ip) const
{
    struct in_addr addr;
    if (inet_pton(AF_INET, ip.c_str(), &addr) != 1)
    {
        return Arp2HostFilterResult::REJECT;
    }
    uint32_t v = ntohl(addr.s_addr);
    uint8_t a = static_cast<uint8_t>((v >> 24) & 0xff);
    uint8_t b = static_cast<uint8_t>((v >> 16) & 0xff);
    if (a == 0 || a == 127)
    {
        return Arp2HostFilterResult::REJECT;
    }
    if (a == 169 && b == 254)
    {
        return Arp2HostFilterResult::REJECT;
    }
    if (a >= 224)
    {
        // multicast 224/4 and reserved 240/4 (incl. 255.255.255.255)
        return Arp2HostFilterResult::REJECT;
    }
    return Arp2HostFilterResult::PASS;
}

Arp2HostVlanFdbResult Arp2Host::vlanFdbCheck(const Arp2HostNeigh &neigh)
{
    if (neigh.ifname.compare(0, strlen("Vlan"), "Vlan") != 0)
    {
        return Arp2HostVlanFdbResult::PASS;
    }
    if (neigh.mac.empty())
    {
        SWSS_LOG_WARN("ARP2HOST: neigh MAC missing for %s on %s",
                      neigh.ip.c_str(), neigh.ifname.c_str());
        return Arp2HostVlanFdbResult::REJECT_PERMANENT;
    }
    string key = neigh.ifname + ":" + neigh.mac;
    string type;
    try
    {
        if (!m_stateFdbTable->hget(key, ARP2HOST_FDB_TYPE_FIELD, type))
        {
            SWSS_LOG_WARN("ARP2HOST: FDB entry %s missing, request pending",
                          key.c_str());
            return Arp2HostVlanFdbResult::WAIT_FDB;
        }
    }
    catch (const exception &e)
    {
        SWSS_LOG_WARN("ARP2HOST: FDB lookup failed for %s: %s, request pending",
                      key.c_str(), e.what());
        return Arp2HostVlanFdbResult::WAIT_FDB;
    }
    if (type == ARP2HOST_FDB_TYPE_DYNAMIC || type == ARP2HOST_FDB_TYPE_STATIC)
    {
        return Arp2HostVlanFdbResult::PASS;
    }
    SWSS_LOG_WARN("ARP2HOST: FDB entry %s type is '%s', reject",
                  key.c_str(), type.c_str());
    return Arp2HostVlanFdbResult::REJECT_PERMANENT;
}

bool Arp2Host::validateIfnameToken(const string &ifname) const
{
    if (ifname.empty())
    {
        return false;
    }
    static const char *prefixes[] = {"Ethernet", "Vlan", "PortChannel"};
    bool prefixed = false;
    string suffix;
    for (const char *p : prefixes)
    {
        size_t len = strlen(p);
        if (ifname.compare(0, len, p) == 0)
        {
            prefixed = true;
            suffix = ifname.substr(len);
            break;
        }
    }
    if (!prefixed || suffix.empty())
    {
        return false;
    }
    for (char c : suffix)
    {
        if (!isdigit(static_cast<unsigned char>(c)))
        {
            return false;
        }
    }
    return true;
}

bool Arp2Host::validatePrefixToken(const string &prefix) const
{
    size_t slash = prefix.find('/');
    if (slash == string::npos || slash == 0)
    {
        return false;
    }
    if (prefix.substr(slash) != "/32")
    {
        return false;
    }
    string ip = prefix.substr(0, slash);
    struct in_addr addr;
    return inet_pton(AF_INET, ip.c_str(), &addr) == 1;
}

bool Arp2Host::routeReplace(const string &prefix, const string &ifname)
{
    if (!validatePrefixToken(prefix) || !validateIfnameToken(ifname))
    {
        SWSS_LOG_ERROR("ARP2HOST: invalid token in routeReplace: prefix=%s ifname=%s",
                       prefix.c_str(), ifname.c_str());
        return false;
    }
    string cmd = string(IP_CMD) + " route replace " + prefix + " dev " + ifname +
                 " table " + to_string(ARP2HOST_TABLE_ID) +
                 " proto " + to_string(ARP2HOST_PROTO) + " scope link 2>&1";
    string out;
    int rc = swss::exec(cmd, out);
    if (rc == 0)
    {
        SWSS_LOG_DEBUG("ARP2HOST: route replaced: %s dev %s", prefix.c_str(),
                       ifname.c_str());
        return true;
    }
    SWSS_LOG_ERROR("ARP2HOST: Failed cmd:%s, res=%s, ret=%d",
                   cmd.c_str(), out.c_str(), rc);
    return false;
}

bool Arp2Host::routeDel(const string &prefix, const string &ifname)
{
    if (!validatePrefixToken(prefix) || !validateIfnameToken(ifname))
    {
        SWSS_LOG_ERROR("ARP2HOST: invalid token in routeDel: prefix=%s ifname=%s",
                       prefix.c_str(), ifname.c_str());
        return false;
    }
    string cmd = string(IP_CMD) + " route del " + prefix + " dev " + ifname +
                 " table " + to_string(ARP2HOST_TABLE_ID) +
                 " proto " + to_string(ARP2HOST_PROTO) + " 2>&1";
    string out;
    int rc = swss::exec(cmd, out);
    if (rc == 0)
    {
        SWSS_LOG_DEBUG("ARP2HOST: route deleted: %s dev %s", prefix.c_str(),
                       ifname.c_str());
        return true;
    }
    if (out.find("No such process") != string::npos ||
        out.find("Cannot find device") != string::npos ||
        out.find("No such device") != string::npos ||
        out.find("No such file or directory") != string::npos ||
        out.find("RTNETLINK answers: No such") != string::npos)
    {
        SWSS_LOG_DEBUG("ARP2HOST: route already absent: %s dev %s",
                       prefix.c_str(), ifname.c_str());
        return true;
    }
    SWSS_LOG_ERROR("ARP2HOST: Failed cmd:%s, res=%s, ret=%d",
                   cmd.c_str(), out.c_str(), rc);
    return false;
}

bool Arp2Host::routeDelWithoutProto(const string &prefix, const string &ifname)
{
    if (!validatePrefixToken(prefix) || !validateIfnameToken(ifname))
    {
        return false;
    }
    string cmd = string(IP_CMD) + " route del " + prefix + " dev " + ifname +
                 " table " + to_string(ARP2HOST_TABLE_ID) + " 2>&1";
    string out;
    int rc = swss::exec(cmd, out);
    if (rc == 0)
    {
        SWSS_LOG_DEBUG("ARP2HOST: route deleted without proto: %s dev %s",
                       prefix.c_str(), ifname.c_str());
        return true;
    }
    if (out.find("No such process") != string::npos ||
        out.find("Cannot find device") != string::npos ||
        out.find("No such device") != string::npos ||
        out.find("No such file or directory") != string::npos ||
        out.find("RTNETLINK answers: No such") != string::npos)
    {
        return true;
    }
    SWSS_LOG_ERROR("ARP2HOST: Failed cmd:%s, res=%s, ret=%d",
                   cmd.c_str(), out.c_str(), rc);
    return false;
}

bool Arp2Host::routeFlush()
{
    string cmd = string(IP_CMD) + " route flush table " + to_string(ARP2HOST_TABLE_ID) +
                 " proto " + to_string(ARP2HOST_PROTO) + " 2>&1";
    string out;
    int rc = swss::exec(cmd, out);
    if (rc == 0)
    {
        SWSS_LOG_DEBUG("ARP2HOST: table %d proto %d flushed", ARP2HOST_TABLE_ID,
                       ARP2HOST_PROTO);
        return true;
    }
    SWSS_LOG_ERROR("ARP2HOST: Failed cmd:%s, res=%s, ret=%d",
                   cmd.c_str(), out.c_str(), rc);
    return false;
}

bool Arp2Host::routeBatch(const vector<Arp2HostRouteOp> &ops)
{
    if (ops.empty())
    {
        return true;
    }
    for (const auto &op : ops)
    {
        if (!validatePrefixToken(op.prefix) || !validateIfnameToken(op.ifname))
        {
            SWSS_LOG_ERROR("ARP2HOST: invalid token in batch: prefix=%s ifname=%s",
                           op.prefix.c_str(), op.ifname.c_str());
            return false;
        }
    }

    char path[] = "/tmp/arp2host-batch-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0)
    {
        SWSS_LOG_ERROR("ARP2HOST: mkstemp failed: %s", strerror(errno));
        return false;
    }
    if (fchmod(fd, 0600) != 0)
    {
        SWSS_LOG_WARN("ARP2HOST: fchmod failed: %s", strerror(errno));
    }

    ostringstream content;
    for (const auto &op : ops)
    {
        content << (op.add ? "route replace " : "route del ") << op.prefix
                << " dev " << op.ifname
                << " table " << ARP2HOST_TABLE_ID
                << " proto " << ARP2HOST_PROTO
                << (op.add ? " scope link" : "")
                << "\n";
    }
    string data = content.str();
    const char *p = data.c_str();
    size_t remaining = data.size();
    while (remaining > 0)
    {
        ssize_t n = write(fd, p, remaining);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            SWSS_LOG_ERROR("ARP2HOST: batch file write failed: %s", strerror(errno));
            close(fd);
            unlink(path);
            return false;
        }
        p += n;
        remaining -= static_cast<size_t>(n);
    }
    close(fd);

    string cmd = string(IP_CMD) + " -force -batch " + path + " 2>&1";
    string out;
    int rc = swss::exec(cmd, out);
    unlink(path);
    if (rc != 0)
    {
        SWSS_LOG_ERROR("ARP2HOST: Failed cmd:%s, res=%s, ret=%d",
                       cmd.c_str(), out.c_str(), rc);
        return false;
    }
    SWSS_LOG_DEBUG("ARP2HOST: batch executed with %zu operation(s)", ops.size());
    return true;
}

void Arp2Host::enqueueRouteOp(const Arp2HostRouteOp &op)
{
    bool wasEmpty = m_pendingOps.empty();

    // Fold: latest operation per (prefix, ifname) wins
    for (auto it = m_pendingOps.begin(); it != m_pendingOps.end();)
    {
        if (it->prefix == op.prefix && it->ifname == op.ifname)
        {
            it = m_pendingOps.erase(it);
        }
        else
        {
            ++it;
        }
    }
    m_pendingOps.push_back(op);

    if (wasEmpty && m_mergeWindowTimer)
    {
        m_mergeWindowTimer->start();
    }
}

void Arp2Host::flushMergeWindow()
{
    if (m_pendingOps.empty())
    {
        return;
    }
    vector<Arp2HostRouteOp> ops(m_pendingOps.begin(), m_pendingOps.end());
    m_pendingOps.clear();

    // rc == 0 means the whole batch applied (netlink is synchronous)
    if (routeBatch(ops))
    {
        for (const auto &op : ops)
        {
            if (op.add)
            {
                expectedAdd(op.prefix, op.ifname);
            }
            else
            {
                expectedRemove(op.prefix, op.ifname);
            }
        }
        return;
    }

    // Batch failed: replay one by one (replace/del are idempotent)
    SWSS_LOG_WARN("ARP2HOST: batch of %zu operation(s) failed, replaying "
                  "one by one", ops.size());
    for (const auto &op : ops)
    {
        bool ok = op.add ? routeReplace(op.prefix, op.ifname)
                         : routeDel(op.prefix, op.ifname);
        if (!ok)
        {
            SWSS_LOG_ERROR("ARP2HOST: %s failed for %s dev %s",
                           op.add ? "publish" : "withdraw",
                           op.prefix.c_str(), op.ifname.c_str());
            continue;
        }
        if (op.add)
        {
            expectedAdd(op.prefix, op.ifname);
        }
        else
        {
            expectedRemove(op.prefix, op.ifname);
        }
        SWSS_LOG_NOTICE("ARP2HOST: %s %s dev %s",
                        op.add ? "published" : "withdrawn",
                        op.prefix.c_str(), op.ifname.c_str());
    }
}

void Arp2Host::convergeOnEnable(const string &ifname)
{
    vector<string> keys;
    try
    {
        m_stateNeighTable->getKeys(keys);
    }
    catch (const exception &e)
    {
        SWSS_LOG_ERROR("ARP2HOST: convergeOnEnable read NEIGH_TABLE failed: %s",
                       e.what());
        return;
    }
    const string keyPrefix = ifname + "|";
    for (const string &key : keys)
    {
        if (key.compare(0, keyPrefix.size(), keyPrefix) != 0)
        {
            continue;
        }
        string ipPart = key.substr(keyPrefix.size());
        if (ipPart.empty() || ipPart.find('|') != string::npos)
        {
            continue;
        }
        string mac;
        string state;
        try
        {
            if (!m_stateNeighTable->hget(key, ARP2HOST_NEIGH_FIELD, mac) ||
                !m_stateNeighTable->hget(key, ARP2HOST_NEIGH_STATE_FIELD, state))
            {
                continue;
            }
        }
        catch (const exception &e)
        {
            SWSS_LOG_WARN("ARP2HOST: NEIGH_TABLE query failed for %s: %s",
                          key.c_str(), e.what());
            continue;
        }
        Arp2HostNeigh neigh;
        neigh.ifname = ifname;
        neigh.ip = ipPart;
        neigh.mac = mac;
        neigh.state = state;
        onNeighSet(neigh);
    }
}

void Arp2Host::convergeOnDisable(const string &ifname)
{
    // Cancel pending adds of this interface; keep pending dels
    for (auto it = m_pendingOps.begin(); it != m_pendingOps.end();)
    {
        if (it->ifname == ifname && it->add)
        {
            it = m_pendingOps.erase(it);
        }
        else
        {
            ++it;
        }
    }

    // Withdraw every expected route of this interface
    vector<string> prefixes;
    for (const auto &kv : m_expectedRoutes)
    {
        if (kv.second == ifname)
        {
            prefixes.push_back(kv.first);
        }
    }
    for (const string &prefix : prefixes)
    {
        Arp2HostRouteOp op;
        op.prefix = prefix;
        op.ifname = ifname;
        op.add = false;
        enqueueRouteOp(op);
    }

    pendingRemoveByIfname(ifname);

    // Last enabled interface disabled -> full cleanup
    if (m_enabledInterfaces.empty())
    {
        fullCleanup();
    }
}

void Arp2Host::expectedAdd(const string &prefix, const string &ifname)
{
    m_expectedRoutes[prefix] = ifname;
    SWSS_LOG_DEBUG("ARP2HOST: expected add %s -> %s", prefix.c_str(),
                   ifname.c_str());
}

void Arp2Host::expectedRemove(const string &prefix, const string &ifname)
{
    auto it = m_expectedRoutes.find(prefix);
    if (it != m_expectedRoutes.end() &&
        (ifname.empty() || it->second == ifname))
    {
        m_expectedRoutes.erase(it);
        SWSS_LOG_DEBUG("ARP2HOST: expected remove %s", prefix.c_str());
    }
}

void Arp2Host::pendingAdd(const string &vlan, const string &mac,
                          const string &ifname, const string &ip)
{
    Arp2HostFdbPending p;
    p.vlan = vlan;
    p.mac = mac;
    p.ifname = ifname;
    p.ip = ip;
    m_fdbPending[{vlan, mac}] = p;
    SWSS_LOG_INFO("ARP2HOST: pending add: vlan=%s mac=%s ifname=%s ip=%s",
                  vlan.c_str(), mac.c_str(), ifname.c_str(), ip.c_str());
}

void Arp2Host::pendingRemoveByIfname(const string &ifname)
{
    for (auto it = m_fdbPending.begin(); it != m_fdbPending.end();)
    {
        if (it->second.ifname == ifname)
        {
            it = m_fdbPending.erase(it);
        }
        else
        {
            ++it;
        }
    }
}

void Arp2Host::pendingRemoveByNeighbor(const string &ifname, const string &ip)
{
    for (auto it = m_fdbPending.begin(); it != m_fdbPending.end();)
    {
        if (it->second.ifname == ifname && it->second.ip == ip)
        {
            it = m_fdbPending.erase(it);
        }
        else
        {
            ++it;
        }
    }
}

void Arp2Host::reevaluatePending(const string &vlan, const string &mac)
{
    auto it = m_fdbPending.find({vlan, mac});
    if (it == m_fdbPending.end())
    {
        return;
    }
    Arp2HostFdbPending p = it->second;

    // Publish strictly from the current NEIGH_TABLE fact: missing or
    // non-ok drops the pending, query failure keeps it pending (fail-closed)
    string neighKey = p.ifname + "|" + p.ip;
    string curMac;
    string curState;
    try
    {
        if (!m_stateNeighTable->hget(neighKey, ARP2HOST_NEIGH_FIELD, curMac) ||
            !m_stateNeighTable->hget(neighKey, ARP2HOST_NEIGH_STATE_FIELD, curState) ||
            curState != ARP2HOST_NEIGH_STATE_OK)
        {
            SWSS_LOG_WARN("ARP2HOST: pending neighbor %s on %s no longer "
                          "state=ok in NEIGH_TABLE, dropping pending "
                          "(vlan %s mac %s)",
                          p.ip.c_str(), p.ifname.c_str(), vlan.c_str(), mac.c_str());
            m_fdbPending.erase(it);
            return;
        }
    }
    catch (const exception &e)
    {
        SWSS_LOG_WARN("ARP2HOST: NEIGH_TABLE query failed for pending %s on "
                      "%s: %s, keeping pending",
                      p.ip.c_str(), p.ifname.c_str(), e.what());
        return;
    }

    Arp2HostNeigh neigh;
    neigh.ifname = p.ifname;
    neigh.ip = p.ip;
    neigh.mac = curMac;
    neigh.state = curState;

    Arp2HostFilterResult r = passFilters(neigh);
    if (r == Arp2HostFilterResult::WAIT_FDB)
    {
        SWSS_LOG_INFO("ARP2HOST: pending re-evaluation still waiting FDB: "
                      "%s on %s", p.ip.c_str(), p.ifname.c_str());
        return;
    }
    m_fdbPending.erase(it);
    if (r == Arp2HostFilterResult::REJECT)
    {
        SWSS_LOG_WARN("ARP2HOST: pending re-evaluated and rejected: %s on %s "
                      "(vlan %s mac %s)",
                      p.ip.c_str(), p.ifname.c_str(), vlan.c_str(), mac.c_str());
        return;
    }

    string prefix = p.ip + "/32";
    auto e = m_expectedRoutes.find(prefix);
    if (e != m_expectedRoutes.end() && e->second == p.ifname)
    {
        SWSS_LOG_DEBUG("ARP2HOST: pending re-evaluation already published: %s",
                       prefix.c_str());
        return;
    }
    Arp2HostRouteOp op;
    op.prefix = prefix;
    op.ifname = p.ifname;
    op.add = true;
    enqueueRouteOp(op);
    SWSS_LOG_NOTICE("ARP2HOST: pending re-evaluated and queued for publish: "
                    "%s on %s", prefix.c_str(), p.ifname.c_str());
}
