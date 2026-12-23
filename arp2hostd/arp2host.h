//------------------------------------------------------------------------------
// arp2host.h
//
// ARP2HOST: publish local IPv4 ARP neighbors as /32 host routes in kernel
// table ARP2HOST_TABLE_ID (proto ARP2HOST_PROTO) for BGP redistribute
// table-direct. Control plane only: never enters main table / FPM / ASIC.
//------------------------------------------------------------------------------

#ifndef __ARP2HOST_H__
#define __ARP2HOST_H__

#include <deque>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "dbconnector.h"
#include "select.h"
#include "selectabletimer.h"
#include "subscriberstatetable.h"
#include "table.h"

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

// Dedicated kernel routing table id (fixed, no config knob)
#define ARP2HOST_TABLE_ID                       200

// Routing proto id: ownership marker only; unknown proto maps to
// ZEBRA_ROUTE_KERNEL (never use static or other known protos)
#define ARP2HOST_PROTO                          200

// Route add/withdraw merge window (ms): one ip -force -batch per window
#define ARP2HOST_MERGE_WINDOW_MS                50

// Excluded interface prefixes; lo / eth0 / docker0 are exact-name excludes
#define INBAND_PREFIX                           "inband"
#define VXLAN_PREFIX                            "Vxlan"
#define VNET_PREFIX                             "Vnet"
#define BRVXLAN_PREFIX                          "Brvxlan"

// -----------------------------------------------------------------------------
// Table / field names
// -----------------------------------------------------------------------------

// STATE_DB NEIGH_TABLE (written by NeighOrch, consumed by arp2hostd only);
// key NEIGH_TABLE|<ifname>|<IP>, table name constant from schema.h
#define ARP2HOST_NEIGH_FIELD                    "neigh"
#define ARP2HOST_NEIGH_STATE_FIELD              "state"
#define ARP2HOST_NEIGH_STATE_OK                 "ok"

// STATE_DB FDB_TABLE (read-only; key <Vlan>:<MAC>); type dynamic/static
#define ARP2HOST_FDB_TYPE_FIELD                 "type"
#define ARP2HOST_FDB_TYPE_DYNAMIC               "dynamic"
#define ARP2HOST_FDB_TYPE_STATIC                "static"

// arp2host field in CONFIG_DB interface tables; missing field == disable
#define ARP2HOST_CONFIG_FIELD                   "arp2host"
#define ARP2HOST_FIELD_ENABLE                   "enable"
#define ARP2HOST_FIELD_DISABLE                  "disable"

// -----------------------------------------------------------------------------
// Data structures
// -----------------------------------------------------------------------------

// One neighbor event from STATE_DB NEIGH_TABLE
struct Arp2HostNeigh
{
    std::string ifname;             // kernel ifname (CONFIG_DB uses the same names)
    std::string ip;                 // neighbor IPv4
    std::string mac;                // neighbor MAC
    std::string state;              // must == "ok" to publish
};

// FDB pending entry, keyed (Vlan name, MAC); memory only
struct Arp2HostFdbPending
{
    std::string vlan;
    std::string mac;
    std::string ifname;
    std::string ip;
};

// Route operation pending in the merge window; latest op per (prefix, ifname) wins
struct Arp2HostRouteOp
{
    std::string prefix;             // /32 prefix
    std::string ifname;             // egress interface
    bool add;                       // true = replace, false = del
};

// FDB lookup verdict for a Vlan-interface neighbor
enum class Arp2HostVlanFdbResult
{
    PASS,                           // FDB entry exists and type == dynamic or static
    REJECT_PERMANENT,               // FDB type not accepted or MAC missing: fail-closed, no pending
    WAIT_FDB                        // entry missing or query failed: record pending
};

// Verdict of the filter chain
enum class Arp2HostFilterResult
{
    PASS,                           // enter the add flow
    REJECT,                         // fail-closed: no publish
    WAIT_FDB                        // record pending, re-evaluate on FDB event
};

// -----------------------------------------------------------------------------
// Arp2Host daemon
// -----------------------------------------------------------------------------
class Arp2Host
{
public:
    // Connects DBs, creates subscriptions/timer, loads the enabled-interface
    // snapshot; throws on failure (process exits, supervisord restarts)
    Arp2Host();
    ~Arp2Host();

    // Release subscriptions/timer/connections (route cleanup is fullCleanup)
    void shutdown();

    // Event-loop selectables: 5 subscriptions + merge window timer
    void getSelectables(std::vector<swss::Selectable *> &selectables);

    // Pop and dispatch events from one ready selectable
    void onSelectableEvent(swss::Selectable *selectable);

    // Drain subscription snapshots and build the startup routes
    void buildStartupSnapshot();

    // Flush table 200 proto 200; on flush failure delete the expected-set
    // routes one by one (no kernel dump)
    void fullCleanup();

private:
    // NEIGH SET: precheck + filter chain -> enqueue add (or record pending)
    void onNeighSet(const Arp2HostNeigh &neigh);

    // NEIGH DEL: enqueue idempotent del, clear expected/pending
    void onNeighDel(const Arp2HostNeigh &neigh);

    // FDB SET dynamic: re-evaluate matching pending; SET static: drop
    // pending; DEL: no action
    void onFdbEvent(const std::string &op, const std::string &vlan,
                    const std::string &mac, const std::string &type);

    // Interface arp2host config change from the three interface table subs
    void onInterfaceEvent(const std::string &table, const std::string &ifname,
                          const std::string &state);

    // Entry pop handlers shared by the event loop and the startup snapshot
    void processNeighEntries(std::deque<swss::KeyOpFieldsValuesTuple> &entries);
    void processFdbEntries(std::deque<swss::KeyOpFieldsValuesTuple> &entries);
    void processInterfaceEntries(const std::string &table,
                                 std::deque<swss::KeyOpFieldsValuesTuple> &entries);

    // ---------------- Filter chain ----------------

    // Drop events for interfaces without arp2host=enable before filtering
    bool entryPrecheckEnabled(const std::string &ifname);

    // Full filter chain (enable check already done at precheck)
    Arp2HostFilterResult passFilters(const Arp2HostNeigh &neigh);

    // IPv4 neighbors only
    Arp2HostFilterResult isIpv4(const Arp2HostNeigh &neigh) const;

    // NEIGH state field must == "ok"
    Arp2HostFilterResult stateOk(const Arp2HostNeigh &neigh) const;

    // Exclude lo / eth0 / docker0 / inband* / Vxlan* / Vnet* / Brvxlan*
    Arp2HostFilterResult excludeInterface(const std::string &ifname) const;

    // Interface present in the enabled set
    bool interfaceEnabled(const std::string &ifname) const;

    // Exclude reserved addresses (0/8, 127/8, 169.254/16, 224/4, 240/4)
    Arp2HostFilterResult excludeReservedAddress(const std::string &ip) const;

    // Require STATE_DB FDB_TABLE type == dynamic or static (Vlan neighbors only)
    Arp2HostVlanFdbResult vlanFdbCheck(const Arp2HostNeigh &neigh);

    // ---------------- Command execution and validation ----------------

    // Whitelist: Ethernet / Vlan / PortChannel + all-digit suffix
    bool validateIfnameToken(const std::string &ifname) const;

    // inet_pton(AF_INET) + exact "/32" mask
    bool validatePrefixToken(const std::string &prefix) const;

    // ip route replace <prefix> dev <if> table 200 proto 200 scope link
    bool routeReplace(const std::string &prefix, const std::string &ifname);

    // ip route del <prefix> dev <if> table 200 proto 200 (idempotent)
    bool routeDel(const std::string &prefix, const std::string &ifname);

    // ip route del <prefix> dev <if> table 200 (cleanup fallback only)
    bool routeDelWithoutProto(const std::string &prefix, const std::string &ifname);

    // ip route flush table 200 proto 200 (cleanup only)
    bool routeFlush();

    // mkstemp(0600) batch file -> ip -force -batch -> unlink
    bool routeBatch(const std::vector<Arp2HostRouteOp> &ops);

    // ---------------- Merge window ----------------

    // Enqueue the op; start the one-shot timer when the window is empty
    void enqueueRouteOp(const Arp2HostRouteOp &op);

    // Run one ip -force -batch (rc == 0: all applied); on failure replay
    // one by one (idempotent) and update the expected set per outcome
    void flushMergeWindow();

    // ---------------- Interface enable convergence ----------------

    // Convert all state=ok neighbors of the interface
    void convergeOnEnable(const std::string &ifname);

    // Withdraw the interface routes from the expected set + clear pending;
    // last enabled interface triggers fullCleanup
    void convergeOnDisable(const std::string &ifname);

    // ---------------- Expected set and pending (memory only) ----------------

    void expectedAdd(const std::string &prefix, const std::string &ifname);
    void expectedRemove(const std::string &prefix, const std::string &ifname);

    void pendingAdd(const std::string &vlan, const std::string &mac,
                    const std::string &ifname, const std::string &ip);
    void pendingRemoveByIfname(const std::string &ifname);
    void pendingRemoveByNeighbor(const std::string &ifname, const std::string &ip);

    // Re-evaluate a pending entry on FDB SET (re-read NEIGH_TABLE fact first)
    void reevaluatePending(const std::string &vlan, const std::string &mac);

private:
    // DB connections
    std::unique_ptr<swss::DBConnector> m_stateDb;                   // STATE_DB
    std::unique_ptr<swss::DBConnector> m_configDb;                  // CONFIG_DB

    // Subscriptions: STATE_DB x2 + CONFIG_DB x3
    std::unique_ptr<swss::SubscriberStateTable> m_neighSubscriber;              // NEIGH_TABLE
    std::unique_ptr<swss::SubscriberStateTable> m_fdbSubscriber;                // FDB_TABLE
    std::unique_ptr<swss::SubscriberStateTable> m_interfaceSubscriber;          // INTERFACE
    std::unique_ptr<swss::SubscriberStateTable> m_portchannelInterfaceSubscriber; // PORTCHANNEL_INTERFACE
    std::unique_ptr<swss::SubscriberStateTable> m_vlanInterfaceSubscriber;      // VLAN_INTERFACE

    // Read-only table handles
    std::unique_ptr<swss::Table> m_stateNeighTable;                 // NEIGH_TABLE queries
    std::unique_ptr<swss::Table> m_stateFdbTable;                   // FDB_TABLE queries

    // Merge window one-shot timer
    std::unique_ptr<swss::SelectableTimer> m_mergeWindowTimer;

    // In-memory sets
    std::set<std::string> m_enabledInterfaces;          // arp2host=enable ifnames
    std::map<std::string, std::string> m_expectedRoutes;            // /32 prefix -> ifname
    std::map<std::pair<std::string, std::string>, Arp2HostFdbPending> m_fdbPending;
                                                        // key (Vlan, MAC)
    std::deque<Arp2HostRouteOp> m_pendingOps;                       // ops in the merge window
};

#endif // __ARP2HOST_H__
